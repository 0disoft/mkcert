package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"strings"
)

type diagnosisCode string

const (
	diagnosisReady            diagnosisCode = "ready"
	diagnosisNoCA             diagnosisCode = "ca_missing"
	diagnosisInvalidCA        diagnosisCode = "ca_unreadable"
	diagnosisExpiredCA        diagnosisCode = "ca_expired"
	diagnosisNoProfile        diagnosisCode = "profile_missing"
	diagnosisMissingTool      diagnosisCode = "tool_missing"
	diagnosisNoJavaHome       diagnosisCode = "java_home_unset"
	diagnosisNoKeystore       diagnosisCode = "keystore_missing"
	diagnosisUnsupported      diagnosisCode = "unsupported"
	diagnosisPermission       diagnosisCode = "permission_denied"
	diagnosisTimeout          diagnosisCode = "inspection_timeout"
	diagnosisInspectionFailed diagnosisCode = "inspection_failed"
	diagnosisAliasConflict    diagnosisCode = "alias_conflict"
	diagnosisIncompletePolicy diagnosisCode = "trust_policy_incomplete"
	diagnosisUntrusted        diagnosisCode = "not_trusted"
	diagnosisNotRegistered    diagnosisCode = "not_registered"
	diagnosisTrustedElsewhere diagnosisCode = "trusted_elsewhere"
)

type diagnosisCA struct {
	caStatus
	ReasonCode diagnosisCode `json:"reason_code"`
	NextAction string        `json:"next_action,omitempty"`
}

type diagnosisStore struct {
	trustResult
	ReasonCode diagnosisCode `json:"reason_code"`
	NextAction string        `json:"next_action,omitempty"`
}

type diagnosisReport struct {
	SchemaVersion int              `json:"schema_version"`
	CA            diagnosisCA      `json:"ca"`
	Stores        []diagnosisStore `json:"stores"`
}

func inspectionFailure(err error) diagnosisCode {
	switch {
	case trustCommandTimedOut(err):
		return diagnosisTimeout
	case errors.Is(err, fs.ErrPermission):
		return diagnosisPermission
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		message := strings.ToLower(err.Error())
		for _, fragment := range []string{"permission denied", "access is denied", "access denied", "operation not permitted", "sec_error_read_only"} {
			if strings.Contains(message, fragment) {
				return diagnosisPermission
			}
		}
	}
	return diagnosisInspectionFailed
}

func diagnoseStore(r trustResult) diagnosisStore {
	d := diagnosisStore{trustResult: r, ReasonCode: r.reason}
	if d.ReasonCode == "" {
		switch r.State {
		case "trusted":
			d.ReasonCode = diagnosisReady
			if r.Registered != nil && !*r.Registered {
				d.ReasonCode = diagnosisTrustedElsewhere
			}
		case "registered":
			d.ReasonCode = diagnosisUntrusted
		case "not_registered":
			d.ReasonCode = diagnosisNotRegistered
		case "no_ca":
			d.ReasonCode = diagnosisNoCA
		case "not_applicable":
			d.ReasonCode = diagnosisUnsupported
		default:
			d.ReasonCode = diagnosisInspectionFailed
		}
	}
	switch d.ReasonCode {
	case diagnosisNoProfile:
		d.NextAction = "Start the browser once to create its profile, then run mkcert -diagnose again."
	case diagnosisMissingTool:
		d.NextAction = "Install the trust store tool shown in detail, then run mkcert -diagnose again."
	case diagnosisNoJavaHome, diagnosisNoKeystore:
		d.NextAction = "Set JAVA_HOME to the Java installation used by your application and check its cacerts file."
	case diagnosisUnsupported:
		d.NextAction = "Use the client's documented CA import procedure for this environment."
	case diagnosisPermission:
		d.NextAction = "Check the account and store permissions; use the store's administrative procedure if required."
	case diagnosisTimeout:
		d.NextAction = "Check whether the trust tool or database is blocked, then retry the inspection."
	case diagnosisAliasConflict:
		d.NextAction = "Inspect the existing alias in this store before attempting to register this CA."
	case diagnosisIncompletePolicy:
		d.NextAction = "Review the default-only trust entry, then run mkcert -install -repair-macos-trust to apply the SSL and basic policies."
	case diagnosisUntrusted, diagnosisNotRegistered:
		d.NextAction = "Run mkcert -install to register and verify the selected trust stores."
	case diagnosisInspectionFailed:
		d.NextAction = "Resolve the inspection error shown in detail, then run mkcert -diagnose again."
	}
	return d
}

func (m *mkcert) diagnose(w io.Writer, selection trustSelection, jsonOutput bool) error {
	status, err := m.inspectStatus(selection)
	report := diagnoseStatus(status)
	if jsonOutput {
		return errors.Join(err, trustFailures(status.Stores), writeIssuanceJSON(w, report))
	}
	return errors.Join(err, trustFailures(status.Stores), writeDiagnosis(w, report))
}

func diagnoseStatus(status statusReport) diagnosisReport {
	ca := diagnosisCA{caStatus: status.CA, ReasonCode: diagnosisReady}
	switch {
	case status.CA.Error != "":
		ca.ReasonCode = diagnosisInvalidCA
		ca.NextAction = "Check the public CA file and CAROOT; restore the matching CA pair from backup if necessary."
	case !status.CA.Present:
		ca.ReasonCode = diagnosisNoCA
		ca.NextAction = "Run mkcert -install to create and register a local CA."
	case status.CA.Expired:
		ca.ReasonCode = diagnosisExpiredCA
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
		writeTrustResults(&text, []trustResult{store.trustResult})
		fmt.Fprintf(&text, "  [%s]", store.ReasonCode)
		if store.NextAction != "" {
			fmt.Fprintf(&text, " %s", store.NextAction)
		}
		fmt.Fprintln(&text)
	}
	_, err := io.WriteString(w, text.String())
	return err
}
