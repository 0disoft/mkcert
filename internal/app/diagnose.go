package app

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/mkcert/internal/truststore"
)

type diagnosisCA struct {
	caStatus
	ReasonCode truststore.DiagnosisCode `json:"reason_code"`
	NextAction string                   `json:"next_action,omitempty"`
}

type diagnosisStore struct {
	truststore.Result
	ReasonCode truststore.DiagnosisCode `json:"reason_code"`
	NextAction string                   `json:"next_action,omitempty"`
}

type diagnosisReport struct {
	SchemaVersion int              `json:"schema_version"`
	CA            diagnosisCA      `json:"ca"`
	Stores        []diagnosisStore `json:"stores"`
}

func diagnoseStore(r truststore.Result) diagnosisStore {
	d := diagnosisStore{Result: r, ReasonCode: r.Reason}
	if d.ReasonCode == "" {
		switch r.State {
		case "trusted":
			d.ReasonCode = truststore.DiagnosisReady
			if r.Registered != nil && !*r.Registered {
				d.ReasonCode = truststore.DiagnosisTrustedElsewhere
			}
		case "registered":
			d.ReasonCode = truststore.DiagnosisUntrusted
		case "not_registered":
			d.ReasonCode = truststore.DiagnosisNotRegistered
		case "no_ca":
			d.ReasonCode = truststore.DiagnosisNoCA
		case "not_applicable":
			d.ReasonCode = truststore.DiagnosisUnsupported
		default:
			d.ReasonCode = truststore.DiagnosisInspectionFailed
		}
	}
	switch d.ReasonCode {
	case truststore.DiagnosisNoProfile:
		d.NextAction = "Start the browser once to create its profile, then run mkcert -diagnose again."
	case truststore.DiagnosisMissingTool:
		d.NextAction = "Install the trust store tool shown in detail, then run mkcert -diagnose again."
	case truststore.DiagnosisNoJavaHome, truststore.DiagnosisNoKeystore:
		d.NextAction = "Set JAVA_HOME to the Java installation used by your application and check its cacerts file."
	case truststore.DiagnosisUnsupported:
		d.NextAction = "Use the client's documented CA import procedure for this environment."
	case truststore.DiagnosisPermission:
		d.NextAction = "Check the account and store permissions; use the store's administrative procedure if required."
	case truststore.DiagnosisTimeout:
		d.NextAction = "Check whether the trust tool or database is blocked, then retry the inspection."
	case truststore.DiagnosisAliasConflict:
		d.NextAction = "Inspect the existing alias in this store before attempting to register this CA."
	case truststore.DiagnosisIncompletePolicy:
		d.NextAction = "Review the default-only trust entry, then run mkcert -install -repair-macos-trust to apply the SSL and basic policies."
	case truststore.DiagnosisUntrusted, truststore.DiagnosisNotRegistered:
		d.NextAction = "Run mkcert -install to register and verify the selected trust stores."
	case truststore.DiagnosisInspectionFailed:
		d.NextAction = "Resolve the inspection error shown in detail, then run mkcert -diagnose again."
	}
	return d
}

func (m *mkcert) diagnose(w io.Writer, selection truststore.Selection, jsonOutput bool) error {
	status, err := m.inspectStatus(selection)
	report := diagnoseStatus(status)
	if jsonOutput {
		return errors.Join(err, truststore.Failures(status.Stores), writeIssuanceJSON(w, report))
	}
	return errors.Join(err, truststore.Failures(status.Stores), writeDiagnosis(w, report))
}

func diagnoseStatus(status statusReport) diagnosisReport {
	ca := diagnosisCA{caStatus: status.CA, ReasonCode: truststore.DiagnosisReady}
	switch {
	case status.CA.Error != "":
		ca.ReasonCode = truststore.DiagnosisInvalidCA
		ca.NextAction = "Check the public CA file and CAROOT; restore the matching CA pair from backup if necessary."
	case !status.CA.Present:
		ca.ReasonCode = truststore.DiagnosisNoCA
		ca.NextAction = "Run mkcert -install to create and register a local CA."
	case status.CA.Expired:
		ca.ReasonCode = truststore.DiagnosisExpiredCA
		ca.NextAction = "Choose a new CAROOT and install a new CA before issuing replacement certificates."
	}
	report := diagnosisReport{SchemaVersion: 1, CA: ca, Stores: make([]diagnosisStore, 0, len(status.Stores))}
	for _, store := range status.Stores {
		report.Stores = append(report.Stores, diagnoseStore(store))
	}
	return report
}

func writeDiagnosis(w io.Writer, report diagnosisReport) error {
	ca := report.CA
	var text strings.Builder
	fmt.Fprintf(&text, "CA: %s [%s]\n", ca.Path, ca.ReasonCode)
	for _, line := range []string{ca.Error, ca.NextAction} {
		if line != "" {
			fmt.Fprintln(&text, "  "+line)
		}
	}
	for _, store := range report.Stores {
		writeTrustResults(&text, []truststore.Result{store.Result})
		fmt.Fprintf(&text, "  [%s]", store.ReasonCode)
		if store.NextAction != "" {
			fmt.Fprintf(&text, " %s", store.NextAction)
		}
		fmt.Fprintln(&text)
	}
	_, err := io.WriteString(w, text.String())
	return err
}
