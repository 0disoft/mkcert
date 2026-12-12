package app

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"filippo.io/mkcert/internal/truststore"
	"filippo.io/mkcert/internal/verification"
)

type projectDiagnosisReport struct {
	SchemaVersion int               `json:"schema_version"`
	Status        string            `json:"status"`
	Trust         diagnosisReport   `json:"trust"`
	Entries       []issuanceResult  `json:"entries"`
	TLS           *projectTLSReport `json:"tls,omitempty"`
	Error         string            `json:"error,omitempty"`
}

func (m *mkcert) runProjectDiagnosis(selection truststore.Selection, stdout io.Writer) error {
	status, caErr := m.inspectStatus(selection)
	report := projectDiagnosisReport{
		SchemaVersion: 1, Status: "ready", Trust: diagnoseStatus(status), Entries: []issuanceResult{},
	}
	// The trust section already resolved the public CA for this report,
	// including when it was absent or could not be read.
	session := issuanceSession{root: m, project: true, publicChecked: true, publicErr: caErr}
	if caErr == nil && status.CA.Present {
		session.ca = m.caCert
	}
	plan, policy, projectErr := m.preflightProject(false)
	if projectErr != nil {
		projectErr = fmt.Errorf("validate project configuration: %w", projectErr)
	}
	var pairErr, tlsErr error
	if projectErr == nil {
		report.Entries, pairErr = plan.issuanceResults(&session, policy, true)
		if m.diagnoseLive {
			report.TLS, tlsErr = m.diagnoseProjectTLS(plan, policy, &session, report.Trust.CA)
		}
	}
	err := errors.Join(caErr, truststore.Failures(status.Stores), projectErr, pairErr, tlsErr)
	switch {
	case err != nil:
		report.Status, report.Error = "failed", err.Error()
	case report.Trust.CA.ReasonCode != truststore.DiagnosisReady || slices.ContainsFunc(report.Trust.Stores, needsTrustAction) ||
		slices.ContainsFunc(report.Entries, requiresIssuance) || (report.TLS != nil && report.TLS.Status != "verified"):
		report.Status = "action_required"
	}
	if m.jsonOutput {
		return errors.Join(err, writeIssuanceJSON(stdout, report))
	}
	return errors.Join(err, writeProjectDiagnosis(stdout, report))
}

func needsTrustAction(store diagnosisStore) bool {
	switch store.ReasonCode {
	case truststore.DiagnosisNotRegistered, truststore.DiagnosisUntrusted, truststore.DiagnosisIncompletePolicy, truststore.DiagnosisAliasConflict:
		return true
	default:
		return false
	}
}

func (m *mkcert) diagnoseProjectTLS(plan projectPlan, policy projectPathPolicy, session *issuanceSession, ca diagnosisCA) (*projectTLSReport, error) {
	report := &projectTLSReport{SchemaVersion: 1, Status: "skipped", Results: []verification.Result{}}
	var err error
	if plan.version < 2 {
		err = fmt.Errorf("-live requires project schema_version 2 or later")
	} else {
		err = plan.validateTLSEndpoints(false)
	}
	if err != nil {
		report.ReasonCode, report.Detail = "invalid_project", err.Error()
		return report, err
	}
	if ca.ReasonCode != truststore.DiagnosisReady {
		report.ReasonCode = string(ca.ReasonCode)
		return report, nil
	}
	report.Status, report.ExpectedCA = "failed", ca.FingerprintSHA256
	if err := m.verifyProjectTLSPlan(plan, policy, session.verificationRoots(), report); err != nil {
		report.Detail = err.Error()
	}
	// Failed endpoints are findings. The report retains their exact reasons.
	return report, nil
}

func writeProjectDiagnosis(stdout io.Writer, report projectDiagnosisReport) error {
	if _, err := fmt.Fprintf(stdout, "Project diagnosis [%s]\n", report.Status); err != nil {
		return err
	}
	if err := writeDiagnosis(stdout, report.Trust); err != nil {
		return err
	}
	for _, result := range report.Entries {
		if err := writeIssuanceResult(stdout, result); err != nil {
			return err
		}
	}
	if report.TLS != nil {
		return writeProjectTLSReport(stdout, *report.TLS)
	}
	return nil
}
