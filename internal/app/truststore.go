package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/truststore"
)

func (m *mkcert) trustResults(selection truststore.Selection, action truststore.Action) []truststore.Result {
	if action == truststore.Check {
		targets := make([]truststore.Target, 0, len(selection))
		m.forEachTrustTarget(selection, false, func(target truststore.Target) {
			targets = append(targets, target)
		})
		return truststore.InspectTargets(targets, m.caCert != nil)
	}

	results := make([]truststore.Result, 0, len(selection))
	m.forEachTrustTarget(selection, action == truststore.Uninstall, func(target truststore.Target) {
		results = append(results, target.Apply(action, m.caCert != nil))
	})
	return results
}

func writeTrustResults(w io.Writer, results []truststore.Result) {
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
		fmt.Fprintln(w, label+": "+truststore.WithDetail(state, r.Detail))
	}
}

func (m *mkcert) reportTrust(selection truststore.Selection, action truststore.Action) error {
	apply := func() error {
		results := m.trustResults(selection, action)
		writeTrustResults(log.Writer(), results)
		return truststore.Failures(results)
	}
	if m.issuer.baseDir != "" && m.caCert != nil && len(selection) > 0 {
		return m.issuer.withCurrentIssuer(m.caCert, apply)
	}
	return apply()
}

func (m *mkcert) warnIfUntrusted(selection truststore.Selection) {
	var warnings []truststore.Result
	for _, r := range m.trustResults(selection, truststore.Check) {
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
	SchemaVersion int                 `json:"schema_version"`
	CA            caStatus            `json:"ca"`
	Stores        []truststore.Result `json:"stores"`
}

func (m *mkcert) inspectStatus(selection truststore.Selection) (statusReport, error) {
	found, err := m.loadCommandCA(false)
	report := statusReport{
		SchemaVersion: 1,
		CA:            caStatus{Path: filepath.Join(m.CAROOT, rootName), Present: found},
		Stores:        []truststore.Result{},
	}
	if err != nil {
		report.CA.Present = fileio.Exists(report.CA.Path)
		report.CA.Error = err.Error()
	} else {
		if found {
			report.CA.FingerprintSHA256 = certificate.Fingerprint(m.caCert.Raw)
			expires := m.caCert.NotAfter.UTC()
			report.CA.NotAfter = &expires
			report.CA.Expired = time.Now().After(expires)
		}
		report.Stores = m.trustResults(selection, truststore.Check)
	}
	return report, err
}

func (m *mkcert) status(w io.Writer, selection truststore.Selection, jsonOutput bool) error {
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
			return errors.Join(err, truststore.Failures(report.Stores), fmt.Errorf("write status: %w", writeErr))
		}
	}
	return errors.Join(err, truststore.Failures(report.Stores))
}

func (m *mkcert) forEachTrustTarget(selection truststore.Selection, includeInactive bool, visit func(truststore.Target)) {
	ca := truststore.Authority{Certificate: m.caCert, Managed: m.managedTrust, RepairMacTrust: m.repairMacTrust}
	ca.ForEach(selection, includeInactive, visit)
}
