package app

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"filippo.io/mkcert/internal/truststore"
)

const rotationRetirementName = ".mkcert-ca-retirement.json"

type rotationTrustReport struct {
	Role   string              `json:"role"`
	SHA256 string              `json:"fingerprint_sha256,omitempty"`
	State  string              `json:"state"`
	Detail string              `json:"detail,omitempty"`
	Stores []publicTrustResult `json:"stores"`
}

type rotationRetirement struct {
	Version   int                 `json:"schema_version"`
	OldSHA256 string              `json:"old_fingerprint_sha256"`
	NextSHA   string              `json:"next_fingerprint_sha256"`
	Stores    []publicTrustResult `json:"stores"`
}

func (state rotationState) loadRetirement() (*rotationRetirement, error) {
	if state.Phase != "retiring" && state.Phase != "retired" {
		return nil, nil
	}
	path := filepath.Join(state.OldDir, rotationRetirementName)
	var record rotationRetirement
	if err := readCAState(path, &record); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if record.Version != 1 || record.OldSHA256 != state.OldSHA256 || record.NextSHA != state.NextSHA || record.Stores == nil {
		return nil, fmt.Errorf("retirement record does not match the CA rotation in %q", state.OldDir)
	}
	return &record, nil
}

func (r *rotationRetirement) saveStore(path string, row publicTrustResult) error {
	next := *r
	i := slices.IndexFunc(r.Stores, func(previous publicTrustResult) bool {
		return previous.Store == row.Store && previous.Path == row.Path
	})
	if i < 0 {
		next.Stores = append(slices.Clone(r.Stores), row)
	} else {
		// If the outcome was saved but the receipt still lists the store,
		// a retry observes the same removal as an already absent entry.
		if r.Stores[i].Disposition == "removed" && row.Disposition == "already_absent" {
			return nil
		}
		next.Stores = slices.Clone(r.Stores)
		next.Stores[i] = row
	}
	if err := writeCAState(path, &next); err != nil {
		return err
	}
	*r = next
	return nil
}

func (r *rotationReport) inspectStatus(live bool) error {
	var err error
	r.Retirement, err = r.loadRetirement()
	if !live {
		return err
	}
	for _, cert := range []struct{ role, dir, sha string }{
		{"old", r.OldDir, r.OldSHA256},
		{"next", r.NextDir, r.NextSHA},
	} {
		result, checkErr := r.rotationState.inspectTrust(cert.role, cert.dir, cert.sha)
		r.LiveTrust = append(r.LiveTrust, result)
		err = errors.Join(err, checkErr)
	}
	return err
}

func (state rotationState) inspectTrust(role, dir, hash string) (rotationTrustReport, error) {
	report := rotationTrustReport{Role: role, SHA256: hash, State: "not_prepared", Stores: []publicTrustResult{}}
	if hash == "" {
		return report, nil
	}
	fail := func(status string, err error) (rotationTrustReport, error) {
		report.State, report.Detail = status, err.Error()
		return report, fmt.Errorf("%s CA: %w", role, err)
	}
	ca, err := rotationCA(dir, hash, false, false)
	if err != nil {
		return fail("ca_unavailable", err)
	}
	path, err := publicTrustReceiptPath(hash)
	if err != nil {
		return fail("receipt_unavailable", err)
	}
	receipt, _, err := loadTrustReceipt(path, hash)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail("receipt_unavailable", err)
	}
	selection, err := truststore.ParseStores(strings.Join(state.Stores, ","))
	if err != nil {
		return fail("check_failed", err)
	}
	expected := slices.Clone(state.Verified)
	for _, entry := range receipt.Entries {
		selection[entry.Store] = true
		expected = append(expected, entry.Location)
	}
	results := inspectRotationLocations(ca, selection, expected)
	for _, result := range results {
		report.Stores = append(report.Stores, describePublicTrust(result, &receipt))
	}
	if err := truststore.Failures(results); err != nil {
		return fail("check_failed", err)
	}
	report.State = "checked"
	return report, nil
}

func inspectRotationLocations(ca *x509.Certificate, selection truststore.Selection, expected []truststore.Location) []truststore.Result {
	targets := managedTargets(ca, selection, true)
	found := make(map[truststore.Location]bool, len(targets)+len(expected))
	for _, target := range targets {
		found[target.PublicLocation()] = true
	}
	for _, loc := range expected {
		if !found[loc] {
			targets = append(targets, truststore.Target{Store: loc.Store, Path: loc.Path, Unavailable: "recorded store is unavailable"})
			found[loc] = true
		}
	}
	return truststore.InspectTargets(targets, true)
}

func (r *rotationReport) retireOldTrust(old *x509.Certificate) error {
	var err error
	r.Retirement, err = r.loadRetirement()
	if err != nil {
		return err
	}
	if err := r.setPhase("retiring"); err != nil {
		return err
	}
	path := filepath.Join(r.OldDir, rotationRetirementName)
	if r.Retirement == nil {
		record := rotationRetirement{Version: 1, OldSHA256: r.OldSHA256, NextSHA: r.NextSHA, Stores: []publicTrustResult{}}
		if err := writeCAState(path, &record); err != nil {
			return err
		}
		r.Retirement = &record
	}
	save := func(row publicTrustResult) error { return r.Retirement.saveStore(path, row) }
	trust, err := changePublicTrust(r.OldSHA256, nil, nil, false, save)
	r.Trust = &trust
	if err != nil {
		return err
	}

	// Previously verified stores can still contain an old CA entry that
	// never belonged to mkcert, such as a pre-existing administrator entry.
	selection := make(truststore.Selection)
	for _, loc := range r.Verified {
		selection[loc.Store] = true
	}
	var recheck []truststore.Result
	for _, result := range inspectRotationLocations(old, selection, r.Verified) {
		loc := truststore.Location{Store: result.Store, Path: result.Path}
		if slices.ContainsFunc(r.Retirement.Stores, func(row publicTrustResult) bool {
			return row.Store == loc.Store && row.Path == loc.Path && row.Disposition != "recheck_required"
		}) {
			continue
		}
		row := describePublicTrust(result, &publicTrustReceipt{})
		switch {
		case result.State == "error" && slices.Contains(r.Verified, loc):
			row.Disposition = "recheck_required"
			recheck = append(recheck, result)
		case result.Registered == nil:
			continue
		case *result.Registered || *result.Trusted:
			row.State, row.Detail = "preserved", "no confirmed ownership for this old CA entry"
			row.Disposition = "preserved_existing"
		default:
			row.Disposition = "already_absent"
		}
		if err := save(row); err != nil {
			return err
		}
		if row.State == "preserved" || row.State == "error" {
			r.Trust.Stores = append(r.Trust.Stores, row)
		}
	}
	if err := truststore.Failures(recheck); err != nil {
		return err
	}
	return r.setPhase("retired")
}

func writeRotationTrust(w io.Writer, report rotationReport) error {
	for _, ca := range report.LiveTrust {
		if _, err := fmt.Fprintf(w, "%s CA trust: %s\n", ca.Role, truststore.WithDetail(ca.State, ca.Detail)); err != nil {
			return err
		}
		for _, row := range ca.Stores {
			state := row.State
			if row.Trusted != nil && row.Registered != nil {
				state = fmt.Sprintf("registered=%t trusted=%t", *row.Registered, *row.Trusted)
			}
			if _, err := fmt.Fprintf(w, "%s %q (%s, %s): %s\n", row.Store, row.Path, row.Scope, row.Ownership, truststore.WithDetail(state, row.Detail)); err != nil {
				return err
			}
		}
	}
	if report.Retirement != nil {
		if _, err := fmt.Fprintln(w, "Recorded old CA retirement:"); err != nil {
			return err
		}
		for _, row := range report.Retirement.Stores {
			if _, err := fmt.Fprintf(w, "%s %q (%s): %s\n", row.Store, row.Path, row.Scope, truststore.WithDetail(row.Disposition, row.Detail)); err != nil {
				return err
			}
		}
	}
	return nil
}
