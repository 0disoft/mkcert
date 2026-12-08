package main

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

type trustLocation struct {
	Store string `json:"store"`
	Path  string `json:"path"`
}

type trustOwnership struct {
	trustLocation
	State string `json:"state"`
}

type publicTrustReceipt struct {
	Version     int              `json:"schema_version"`
	SHA256      string           `json:"fingerprint_sha256"`
	Certificate []byte           `json:"certificate_der"`
	Entries     []trustOwnership `json:"entries"`
}

type publicTrustResult struct {
	trustResult
	Scope       string `json:"scope"`
	Owned       bool   `json:"owned"`
	Ownership   string `json:"ownership"`
	Disposition string `json:"disposition,omitempty"`
}

type publicTrustReport struct {
	Version int                 `json:"schema_version"`
	Action  string              `json:"action"`
	SHA256  string              `json:"fingerprint_sha256"`
	Stores  []publicTrustResult `json:"stores"`
}

func managedTrustAlias(ca *x509.Certificate) string {
	return "mkcert-public-" + fingerprint(ca.Raw)
}

func parseFingerprint(value string) (string, error) {
	value = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), ":", ""))
	if decoded, err := hex.DecodeString(value); err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("expected a SHA-256 certificate fingerprint (64 hexadecimal digits)")
	}
	return value, nil
}

func checkPublicRoot(ca *x509.Certificate, current bool) error {
	if !ca.BasicConstraintsValid || !ca.IsCA || !bytes.Equal(ca.RawSubject, ca.RawIssuer) || ca.CheckSignatureFrom(ca) != nil {
		return fmt.Errorf("expected a self-signed CA certificate authorized to sign certificates")
	}
	now := time.Now()
	if current && (now.Before(ca.NotBefore) || !now.Before(ca.NotAfter)) {
		return fmt.Errorf("the public CA is outside its validity period")
	}
	return nil
}

const maxPublicPEM = 1 << 20

func readPublicPEM(path string) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxPublicPEM+1))
}

func readPublicRoot(path, expected string) (*x509.Certificate, error) {
	data, err := readPublicPEM(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if len(data) > maxPublicPEM || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) ||
		block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, fmt.Errorf("%q must contain exactly one public PEM certificate", path)
	}
	if got := fingerprint(block.Bytes); got != expected {
		return nil, fmt.Errorf("public CA fingerprint mismatch: got %s, expected %s", got, expected)
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return ca, checkPublicRoot(ca, true)
}

func managedStoreSelection() (trustSelection, error) {
	if strings.TrimSpace(os.Getenv("TRUST_STORES")) == "" {
		return trustSelection{"system": true}, nil
	}
	return parseTrustStores(os.Getenv("TRUST_STORES"))
}

func publicTrustStateDir() (string, error) {
	base := defaultCAROOT()
	if base == "" {
		return "", fmt.Errorf("cannot locate per-user state for public CA registrations")
	}
	return filepath.Join(filepath.Dir(base), "mkcert-trust"), nil
}

func publicTrustReceiptPath(hash string) (string, error) {
	dir, err := publicTrustStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, hash+".json"), nil
}

func trustScope(store string) string {
	switch store {
	case "system":
		if runtime.GOOS == "windows" {
			return "current_user"
		}
		return "system_administrator"
	case "nss":
		return "browser_profile"
	default:
		return "java_keystore"
	}
}

func (t trustTarget) publicLocation() trustLocation {
	return trustLocation{Store: t.store, Path: t.path}
}

func managedTargets(ca *x509.Certificate, selection trustSelection, includeInactive bool) []trustTarget {
	var targets []trustTarget
	m := &mkcert{caCert: ca, managedTrust: true}
	m.forEachTrustTarget(selection, includeInactive, func(target trustTarget) {
		targets = append(targets, target)
	})
	return targets
}

func loadTrustReceipt(path, hash string) (publicTrustReceipt, *x509.Certificate, error) {
	var receipt publicTrustReceipt
	if err := readCAState(path, &receipt); err != nil {
		return receipt, nil, err
	}
	if receipt.Version != 1 || receipt.SHA256 != hash || fingerprint(receipt.Certificate) != hash {
		return receipt, nil, fmt.Errorf("invalid public CA receipt for %s", hash)
	}
	seen := make(map[trustLocation]bool, len(receipt.Entries))
	for _, entry := range receipt.Entries {
		if entry.Path == "" || (entry.Store != "system" && entry.Store != "nss" && entry.Store != "java") ||
			(entry.State != "pending" && entry.State != "owned") || seen[entry.trustLocation] {
			return receipt, nil, fmt.Errorf("invalid trust entry in receipt for %s", hash)
		}
		seen[entry.trustLocation] = true
	}
	ca, err := x509.ParseCertificate(receipt.Certificate)
	if err != nil {
		return receipt, nil, err
	}
	return receipt, ca, checkPublicRoot(ca, false)
}

func (r *publicTrustReceipt) setOwnership(location trustLocation, state string) {
	i := slices.IndexFunc(r.Entries, func(e trustOwnership) bool { return e.trustLocation == location })
	switch {
	case state == "" && i >= 0:
		r.Entries = slices.Delete(r.Entries, i, i+1)
	case state != "" && i < 0:
		r.Entries = append(r.Entries, trustOwnership{location, state})
	case state != "":
		r.Entries[i].State = state
	}
}

func (r *publicTrustReceipt) ownership(location trustLocation) string {
	for _, entry := range r.Entries {
		if entry.trustLocation == location {
			return entry.State
		}
	}
	return "unrecorded"
}

func (r *publicTrustReceipt) owns(location trustLocation) bool {
	return r.ownership(location) == "owned"
}

func describePublicTrust(result trustResult, receipt *publicTrustReceipt) publicTrustResult {
	ownership := receipt.ownership(trustLocation{result.Store, result.Path})
	return publicTrustResult{trustResult: result, Scope: trustScope(result.Store), Ownership: ownership, Owned: ownership == "owned"}
}

func saveTrustOwnership(receipt *publicTrustReceipt, path string, location trustLocation, state string) error {
	next := *receipt
	next.Entries = slices.Clone(receipt.Entries)
	next.setOwnership(location, state)
	if err := writeCAState(path, &next); err != nil {
		return err
	}
	*receipt = next
	return nil
}

func (m *mkcert) runPublicTrust(action commandAction, stdout io.Writer) error {
	report, err := m.publicTrust(action)
	if report.Version == 0 {
		return err
	}
	if m.jsonOutput {
		return errors.Join(err, writeIssuanceJSON(stdout, report))
	}
	return errors.Join(err, writePublicTrustReport(stdout, report))
}

func (m *mkcert) publicTrust(action commandAction) (publicTrustReport, error) {
	if action == commandUntrustCA {
		hash, err := parseFingerprint(m.publicUntrust)
		if err != nil {
			return publicTrustReport{}, err
		}
		return changePublicTrust(hash, nil, nil, m.planMode, nil)
	}
	hash, err := parseFingerprint(m.expectedSHA256)
	if err != nil {
		return publicTrustReport{}, err
	}
	ca, err := readPublicRoot(m.publicTrustFile, hash)
	if err != nil {
		return publicTrustReport{}, err
	}
	selection, err := managedStoreSelection()
	if err != nil {
		return publicTrustReport{}, err
	}
	return changePublicTrust(hash, ca, selection, m.planMode, nil)
}

func changePublicTrust(hash string, ca *x509.Certificate, selection trustSelection, preview bool, observeRemoval func(publicTrustResult) error) (publicTrustReport, error) {
	path, err := publicTrustReceiptPath(hash)
	if err != nil {
		return publicTrustReport{}, err
	}
	return changePublicTrustAt(path, hash, ca, selection, preview, observeRemoval)
}

func changePublicTrustAt(path, hash string, ca *x509.Certificate, selection trustSelection, preview bool, observeRemoval func(publicTrustResult) error) (publicTrustReport, error) {
	report := publicTrustReport{Version: 1, SHA256: hash, Action: "register", Stores: []publicTrustResult{}}
	remove := ca == nil
	if remove {
		report.Action = "unregister"
	}
	if preview {
		report.Action = "plan_" + report.Action
	}
	if !preview {
		if remove {
			if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
				return report, nil
			} else if err != nil {
				return report, err
			}
		}
		unlock, err := lockCAState(filepath.Join(filepath.Dir(path), ".mkcert-trust.lock"))
		if err != nil {
			return report, err
		}
		defer unlock()
	}
	receipt, savedCA, err := loadTrustReceipt(path, hash)
	if errors.Is(err, os.ErrNotExist) {
		if remove {
			return report, nil
		}
		receipt = publicTrustReceipt{Version: 1, SHA256: hash, Certificate: ca.Raw, Entries: []trustOwnership{}}
	} else if err != nil {
		return report, err
	}
	if remove {
		ca = savedCA
		selection = make(trustSelection)
		for _, entry := range receipt.Entries {
			selection[entry.Store] = true
		}
	}
	targets := managedTargets(ca, selection, remove)
	return applyPublicTrust(report, &receipt, path, targets, remove, preview, observeRemoval)
}

func applyPublicTrust(report publicTrustReport, receipt *publicTrustReceipt, path string, targets []trustTarget, remove, preview bool, observeRemoval func(publicTrustResult) error) (publicTrustReport, error) {
	index := make(map[trustLocation]trustTarget, len(targets))
	for _, target := range targets {
		index[target.publicLocation()] = target
	}
	var selections []trustLocation
	if remove {
		for _, entry := range receipt.Entries {
			selections = append(selections, entry.trustLocation)
		}
	} else {
		for _, target := range targets {
			selections = append(selections, target.publicLocation())
		}
	}
	for _, location := range selections {
		target, found := index[location]
		var result publicTrustResult
		switch {
		case !found:
			result = describePublicTrust(trustResult{Store: location.Store, Path: location.Path, State: "error", Detail: "recorded store is unavailable"}, receipt)
			result.Disposition = "recheck_required"
		case remove:
			result = removePublicTrustTarget(target, receipt, preview)
		default:
			result = registerPublicTrustTarget(target, receipt, path, preview)
		}
		if remove && !preview {
			// Save the outcome before forgetting which store this CA owned.
			if observeRemoval != nil {
				if err := observeRemoval(result); err != nil {
					report.Stores = append(report.Stores, result)
					return report, err
				}
			}
			if result.State == "removed" || result.State == "already_absent" {
				if err := saveTrustOwnership(receipt, path, location, ""); err != nil {
					result.State, result.Detail = "error", err.Error()
				} else {
					result.Owned, result.Ownership = false, "unrecorded"
				}
			}
		}
		report.Stores = append(report.Stores, result)
	}
	var failed []trustResult
	for _, result := range report.Stores {
		failed = append(failed, result.trustResult)
	}
	return report, trustFailures(failed)
}

func removePublicTrustTarget(t trustTarget, receipt *publicTrustReceipt, preview bool) publicTrustResult {
	result := describePublicTrust(t.apply(checkTrust, true), receipt)
	if result.State == "error" || result.State == "not_applicable" {
		result.State, result.Disposition = "error", "recheck_required"
		return result
	}
	switch {
	case *result.Registered && !result.Owned:
		result.State, result.Detail = "preserved", "creation of this trust entry was not confirmed"
		result.Disposition = "preserved_unconfirmed"
	case !*result.Registered:
		result.State, result.Disposition = "already_absent", "already_absent"
		if *result.Trusted {
			result.Disposition = "preserved_existing"
		}
	case preview:
		result.State = "would_remove"
	default:
		log.Printf("Removing recorded CA %s from %s %q (%s)", receipt.SHA256, t.store, t.path, result.Scope)
		result.trustResult = t.apply(uninstallTrust, true)
		result.Disposition = result.State
		if result.State == "error" {
			result.Disposition = "recheck_required"
		}
	}
	return result
}

func registerPublicTrustTarget(t trustTarget, receipt *publicTrustReceipt, path string, preview bool) publicTrustResult {
	location := t.publicLocation()
	result := describePublicTrust(t.apply(checkTrust, true), receipt)
	if result.State == "error" || result.State == "not_applicable" {
		return result
	}
	fail := func(err error) publicTrustResult {
		result.State, result.Detail = "error", err.Error()
		return result
	}
	if *result.Trusted {
		return result
	}
	if *result.Registered || result.reason == diagnosisAliasConflict {
		return fail(fmt.Errorf("preserved an existing entry that is not usable for this CA"))
	}
	if preview {
		result.State, result.Detail = "would_register", ""
		return result
	}
	if t.installNew == nil || t.path == "" {
		return fail(fmt.Errorf("this store does not support recording new CA entries"))
	}
	log.Printf("Registering public CA %s in %s %q (%s)", receipt.SHA256, t.store, t.path, result.Scope)
	if err := saveTrustOwnership(receipt, path, location, "pending"); err != nil {
		return fail(err)
	}
	result.Owned, result.Ownership = false, "pending"
	added, changeErr := t.installNew()
	result.trustResult = t.apply(checkTrust, true)
	if added {
		if err := saveTrustOwnership(receipt, path, location, "owned"); err != nil {
			return fail(errors.Join(changeErr, err))
		}
		result.Owned, result.Ownership = true, "owned"
	}
	if changeErr != nil {
		return fail(changeErr)
	}
	if result.Trusted == nil || !*result.Trusted {
		return fail(fmt.Errorf("%s", withTrustDetail("CA did not pass trust verification after registration", result.Detail)))
	}
	if added {
		result.State = "installed"
	}
	return result
}

func writePublicTrustReport(w io.Writer, report publicTrustReport) error {
	if _, err := fmt.Fprintf(w, "Public CA %s (%s)\n", report.SHA256, report.Action); err != nil {
		return err
	}
	for _, s := range report.Stores {
		label := fmt.Sprintf("%s %q (%s)", s.Store, s.Path, s.Scope)
		if _, err := fmt.Fprintf(w, "%s: %s\n", label, withTrustDetail(s.State, s.Detail)); err != nil {
			return err
		}
	}
	return nil
}
