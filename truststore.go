package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type trustSelection map[string]bool

func parseTrustStores(value string) (trustSelection, error) {
	switch strings.TrimSpace(value) {
	case "":
		return trustSelection{"system": true, "nss": true, "java": true}, nil
	case "none":
		return trustSelection{}, nil
	}
	stores := make(trustSelection)
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		switch name {
		case "system", "nss", "java":
			stores[name] = true
		default:
			return nil, fmt.Errorf("invalid TRUST_STORES entry %q (use system, nss, java, or none by itself)", name)
		}
	}
	return stores, nil
}

type trustAction string

const (
	checkTrust     trustAction = "status"
	installTrust   trustAction = "install"
	uninstallTrust trustAction = "uninstall"
)

type trustTarget struct {
	store, path, verification string
	unsupported, unavailable  string
	reason                    diagnosisCode
	inspect                   func() (trustState, error)
	install, remove           func() error
	installNew                func() (bool, error)
}

type trustState struct {
	registered, trusted bool
	detail              string
	reason              diagnosisCode
	repairNeeded        bool
}

type trustResult struct {
	Store        string `json:"store"`
	Path         string `json:"path,omitempty"`
	State        string `json:"state"`
	Registered   *bool  `json:"registered"`
	Trusted      *bool  `json:"trusted"`
	Verification string `json:"verification,omitempty"`
	Detail       string `json:"detail,omitempty"`
	reason       diagnosisCode
}

func (t trustTarget) apply(action trustAction, hasCA bool) trustResult {
	r := trustResult{Store: t.store, Path: t.path, Verification: t.verification, reason: t.reason}
	switch {
	case t.unsupported != "":
		r.State, r.Detail = "not_applicable", t.unsupported
		return r
	case t.unavailable != "":
		r.State, r.Detail = "error", t.unavailable
		return r
	case !hasCA:
		r.State = "no_ca"
		return r
	}

	before, err := t.inspect()
	if err != nil {
		r.State, r.Detail = "error", err.Error()
		r.reason = inspectionFailure(err)
		return r
	}
	r.reason = before.reason
	r.Registered, r.Trusted, r.Detail = &before.registered, &before.trusted, before.detail
	switch action {
	case checkTrust:
		switch {
		case before.trusted:
			r.State = "trusted"
		case before.registered:
			r.State = "registered"
		default:
			r.State = "not_registered"
		}
		return r
	case installTrust:
		if before.trusted && !before.repairNeeded {
			r.State = "already_trusted"
			return r
		}
		err = t.install()
	case uninstallTrust:
		if !before.registered {
			r.State = "already_absent"
			return r
		}
		err = t.remove()
	}

	// Even a failed command may have changed a store.
	r.Registered, r.Trusted, r.Detail = nil, nil, ""
	after, verifyErr := t.inspect()
	if verifyErr == nil {
		r.Registered, r.Trusted, r.Detail = &after.registered, &after.trusted, after.detail
	}
	if err = errors.Join(err, verifyErr); err != nil {
		r.State, r.Detail = "error", err.Error()
		return r
	}
	switch {
	case action == installTrust && (!after.trusted || after.repairNeeded):
		r.State, r.Detail = "error", withTrustDetail("CA did not pass trust verification after installation", after.detail)
	case action == uninstallTrust && after.registered:
		r.State, r.Detail = "error", "CA is still registered after removal"
	case action == uninstallTrust:
		r.State = "removed"
	case action == installTrust:
		r.State = "installed"
	}
	return r
}

func withTrustDetail(message, detail string) string {
	if detail != "" {
		return message + ": " + detail
	}
	return message
}

func (m *mkcert) trustResults(selection trustSelection, action trustAction) []trustResult {
	if action == checkTrust {
		targets := make([]trustTarget, 0, len(selection))
		m.forEachTrustTarget(selection, false, func(target trustTarget) {
			targets = append(targets, target)
		})
		return inspectTrustTargets(targets, m.caCert != nil)
	}

	results := make([]trustResult, 0, len(selection))
	m.forEachTrustTarget(selection, action == uninstallTrust, func(target trustTarget) {
		results = append(results, target.apply(action, m.caCert != nil))
	})
	return results
}

func (m *mkcert) forEachTrustTarget(selection trustSelection, includeInactive bool, visit func(trustTarget)) {
	if selection["system"] {
		visit(m.platformTarget())
	}
	if selection["nss"] {
		for _, target := range m.nssTargets(includeInactive) {
			visit(target)
		}
	}
	if selection["java"] {
		visit(m.javaTarget())
	}
}

func inspectTrustTargets(targets []trustTarget, hasCA bool) []trustResult {
	results := make([]trustResult, len(targets))
	if !hasCA || len(targets) < 2 {
		for i, target := range targets {
			results[i] = target.apply(checkTrust, hasCA)
		}
		return results
	}

	// The stores are independent for read-only checks. Limit concurrent
	// subprocesses and write results in the same order as store discovery.
	const parallelChecks = 4
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(parallelChecks, len(targets)) {
		workers.Go(func() {
			for i := range jobs {
				results[i] = targets[i].apply(checkTrust, hasCA)
			}
		})
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	return results
}

func writeTrustResults(w io.Writer, results []trustResult) {
	for _, r := range results {
		label := r.Store
		if r.Path != "" {
			label += " (" + r.Path + ")"
		}
		state := strings.ReplaceAll(r.State, "_", " ")
		if r.Trusted != nil && r.Registered != nil && *r.Trusted && !*r.Registered {
			state += " (trusted through another entry)"
		}
		if r.State == "installed" && r.Store == "nss" {
			state += " (restart the browser)"
		}
		fmt.Fprintln(w, label+": "+withTrustDetail(state, r.Detail))
	}
}

func trustFailures(results []trustResult) error {
	var failed []string
	for _, r := range results {
		if r.State == "error" {
			name := r.Store
			if r.Path != "" {
				name += " (" + r.Path + ")"
			}
			failed = append(failed, name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("trust store checks or changes failed for %s", strings.Join(failed, ", "))
	}
	return nil
}

func (m *mkcert) reportTrust(selection trustSelection, action trustAction) error {
	apply := func() error {
		results := m.trustResults(selection, action)
		writeTrustResults(log.Writer(), results)
		return trustFailures(results)
	}
	if m.issuer.baseDir != "" && m.caCert != nil && len(selection) > 0 {
		return m.issuer.withCurrentIssuer(m.caCert, apply)
	}
	return apply()
}

func (m *mkcert) warnIfUntrusted(selection trustSelection) {
	var warnings []trustResult
	for _, r := range m.trustResults(selection, checkTrust) {
		if r.State != "trusted" && r.State != "not_applicable" {
			warnings = append(warnings, r)
		}
	}
	if len(warnings) > 0 {
		writeTrustResults(log.Writer(), warnings)
		log.Println("Run \"mkcert -status\" to diagnose trust, or \"mkcert -install\" to install the local CA.")
	}
}

type caStatus struct {
	Path              string     `json:"path"`
	Present           bool       `json:"present"`
	FingerprintSHA256 string     `json:"fingerprint_sha256,omitempty"`
	NotAfter          *time.Time `json:"not_after,omitempty"`
	Expired           bool       `json:"expired"`
	Error             string     `json:"error,omitempty"`
}

type statusReport struct {
	SchemaVersion int           `json:"schema_version"`
	CA            caStatus      `json:"ca"`
	Stores        []trustResult `json:"stores"`
}

func (m *mkcert) inspectStatus(selection trustSelection) (statusReport, error) {
	found, err := m.loadCommandCA(false)
	report := statusReport{
		SchemaVersion: 1,
		CA:            caStatus{Path: filepath.Join(m.CAROOT, rootName), Present: found},
		Stores:        []trustResult{},
	}
	if err != nil {
		report.CA.Present = pathExists(report.CA.Path)
		report.CA.Error = err.Error()
	} else {
		if found {
			report.CA.FingerprintSHA256 = fingerprint(m.caCert.Raw)
			expires := m.caCert.NotAfter.UTC()
			report.CA.NotAfter = &expires
			report.CA.Expired = time.Now().After(expires)
		}
		report.Stores = m.trustResults(selection, checkTrust)
	}
	return report, err
}

func (m *mkcert) status(w io.Writer, selection trustSelection, jsonOutput bool) error {
	report, err := m.inspectStatus(selection)
	if jsonOutput {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		if encodeErr := encoder.Encode(report); encodeErr != nil {
			return encodeErr
		}
	} else {
		var text strings.Builder
		fmt.Fprintf(&text, "CA: %s\n", report.CA.Path)
		switch {
		case report.CA.Error != "":
			fmt.Fprintln(&text, report.CA.Error)
		case !report.CA.Present:
			fmt.Fprintln(&text, "No local CA certificate found.")
		default:
			fmt.Fprintf(&text, "SHA-256: %s\nExpires: %s\n", report.CA.FingerprintSHA256, report.CA.NotAfter.Format(time.RFC3339))
			if report.CA.Expired {
				fmt.Fprintln(&text, "The local CA has expired.")
			}
		}
		writeTrustResults(&text, report.Stores)
		if _, writeErr := io.WriteString(w, text.String()); writeErr != nil {
			return errors.Join(err, trustFailures(report.Stores), fmt.Errorf("write status: %w", writeErr))
		}
	}
	return errors.Join(err, trustFailures(report.Stores))
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func pemContainsCertificate(data []byte, sha256 string) bool {
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" && fingerprint(block.Bytes) == sha256 {
			return true
		}
		data = rest
	}
	return false
}

func (m *mkcert) systemTrust(registered bool) (trustState, error) {
	s := trustState{registered: registered}
	_, err := m.caCert.Verify(x509.VerifyOptions{})
	switch {
	case err == nil:
		s.trusted = true
	case errors.As(err, new(x509.UnknownAuthorityError)), errors.As(err, new(x509.CertificateInvalidError)):
		s.detail = err.Error()
	default:
		return s, fmt.Errorf("verify system trust: %w", err)
	}
	return s, nil
}

func verifySystemTrustInput(r io.Reader, w io.Writer) error {
	der, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	s, err := (&mkcert{caCert: cert}).systemTrust(false)
	if err != nil {
		return err
	}
	if s.trusted {
		_, err = fmt.Fprintln(w, "trusted")
	} else {
		_, err = fmt.Fprintln(w, s.detail)
	}
	return err
}

func withPublicCA(der []byte, use func(string) error) error {
	f, err := os.CreateTemp("", "mkcert-public-ca-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	// The certificate is public. Linux's copy into a system anchor directory
	// must be readable by unprivileged clients.
	if err := os.Chmod(f.Name(), 0644); err != nil {
		return err
	}
	return use(f.Name())
}
