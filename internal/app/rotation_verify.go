package app

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/verification"
)

func (m *mkcert) retireVerifiedRotation(base string) (rotationReport, error) {
	return m.retireVerifiedRotationWithCompose(base, runDockerCompose)
}

func (m *mkcert) retireVerifiedRotationWithCompose(base string, run composeCommand) (rotationReport, error) {
	snapshot, err := loadRotation(base)
	if errors.Is(err, os.ErrNotExist) {
		return rotationReport{}, fmt.Errorf("no rotation in %q; run -rotate-ca prepare first", base)
	}
	if err != nil {
		return rotationReport{}, err
	}
	report := newRotationReport(snapshot)
	if err := m.validateRetirement(snapshot); err != nil {
		return report, err
	}
	if snapshot.Phase == "retired" {
		err := report.inspectStatus(false)
		return report, err
	}
	if snapshot.Version != 2 {
		return report, fmt.Errorf("run -rotate-ca migrate before using service verification for retirement")
	}
	if m.requireProjectReady {
		return m.retireReadyRotation(base, snapshot, report, run)
	}

	verification := &projectTLSReport{SchemaVersion: 1, Status: "failed", Results: []verification.Result{}}
	report.ServiceVerification = verification
	scope, err := m.verifyRetirementServices(snapshot, verification)
	if err != nil {
		verification.Detail = err.Error()
		return report, err
	}
	return m.finishVerifiedRetirement(base, snapshot, report, scope, nil)
}

func (m *mkcert) finishVerifiedRetirement(base string, snapshot rotationState, report rotationReport, scope string, recheck func() error) (rotationReport, error) {
	unlock, err := lockCAState(filepath.Join(base, rotationLockName))
	if err != nil {
		return report, err
	}
	defer unlock()
	current, err := loadRotation(base)
	if err != nil {
		return report, err
	}
	report.rotationState = current
	report.ActiveDir, _ = current.activeGeneration()
	if !reflect.DeepEqual(current, snapshot) {
		return report, fmt.Errorf("CA rotation changed during service verification; rerun retirement")
	}
	if recheck != nil {
		if err := recheck(); err != nil {
			return report, err
		}
	}
	// retireRotation checks both CA fingerprints and next-CA store trust
	// under the same lock before retireOldTrust starts changing trust.
	report.RetirementScope = scope
	err = m.retireRotation(&report)
	if report.Phase == "active" {
		report.RetirementScope = current.RetirementScope
	}
	return report, err
}

func (m *mkcert) verifyRetirementServices(state rotationState, report *projectTLSReport) (string, error) {
	report.ReasonCode = "ca_unavailable"
	ca, err := rotationCA(state.NextDir, state.NextSHA, false, true)
	if err != nil {
		return "", err
	}
	report.ExpectedCA = state.NextSHA
	report.ReasonCode = "invalid_project"
	verifier := *m
	verifier.CAROOT, verifier.rotationDirs = state.NextDir, state.generationDirs()
	plan, policy, err := verifier.prepareProjectTLSVerification(false)
	if err != nil {
		return "", err
	}
	scope, err := projectRetirementScope(plan)
	if err != nil {
		return "", err
	}
	if m.requireClientCert {
		scope = certificate.Fingerprint([]byte("require-client-cert:" + scope))
	}
	if state.RetirementScope != "" && state.RetirementScope != scope {
		report.ReasonCode = "verification_scope_changed"
		return "", fmt.Errorf("resume retirement with the original TLS verification scope")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return scope, verifier.verifyProjectTLSPlan(plan, policy, roots, report)
}

func projectRetirementScope(plan projectPlan) (string, error) {
	var targets [][]string
	for _, pair := range plan.pairs {
		for _, endpoint := range pair.endpoints {
			target := []string{pair.id, pair.output.file, endpoint.Address, endpoint.Name}
			if endpoint.clientEntry != "" {
				client := plan.clients[endpoint.clientEntry]
				target = append(target, endpoint.clientEntry, client.file, client.keyFile, endpoint.healthPath)
			}
			targets = append(targets, target)
		}
	}
	slices.SortFunc(targets, slices.Compare[[]string])
	data, err := json.Marshal(targets)
	if err != nil {
		return "", err
	}
	return certificate.Fingerprint(data), nil
}
