package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/verification"
)

type deploymentEntry struct {
	issuanceResult
	Service string `json:"compose_service"`
}

type deploymentReport struct {
	SchemaVersion   int               `json:"schema_version"`
	Mode            string            `json:"mode"`
	Status          string            `json:"status"`
	Entries         []deploymentEntry `json:"entries"`
	Services        []string          `json:"services"`
	Verification    *projectTLSReport `json:"verification,omitempty"`
	Rollback        *projectTLSReport `json:"rollback,omitempty"`
	ReceiptRecorded bool              `json:"rotation_receipt_recorded,omitempty"`
	Error           string            `json:"error,omitempty"`
}

type deploymentReplacement struct {
	pair   projectPair
	change deploymentChange
	files  []fileio.Output
}

func (m *mkcert) runProjectDeployment(stdout io.Writer, run composeCommand) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report := deploymentReport{
		SchemaVersion: 1, Mode: m.deployMode, Status: "failed",
		Entries: []deploymentEntry{}, Services: []string{},
	}
	err := m.deployProject(ctx, run, &report)
	if err != nil {
		report.Error = err.Error()
	}
	if m.jsonOutput {
		return errors.Join(err, writeIssuanceJSON(stdout, report))
	}
	_, writeErr := fmt.Fprintf(stdout, "Compose deployment [%s]\n", report.Status)
	for _, entry := range report.Entries {
		if writeErr != nil {
			break
		}
		writeErr = writeIssuanceResult(stdout, entry.issuanceResult)
	}
	if writeErr == nil && len(report.Services) != 0 {
		_, writeErr = fmt.Fprintf(stdout, "Compose services: %s\n", strings.Join(report.Services, ", "))
	}
	if writeErr == nil && report.ReceiptRecorded {
		_, writeErr = fmt.Fprintln(stdout, "Recorded verified deployment for the active CA rotation.")
	}
	for _, result := range []*projectTLSReport{report.Verification, report.Rollback} {
		if result != nil && writeErr == nil {
			writeErr = writeProjectTLSReport(stdout, *result)
		}
	}
	return errors.Join(err, writeErr)
}

func (m *mkcert) deployProject(ctx context.Context, run composeCommand, report *deploymentReport) error {
	plan, policy, err := m.preflightProject(false)
	if err != nil {
		return fmt.Errorf("validate project: %w", err)
	}
	plan, err = composeDeploymentPlan(plan)
	if err != nil {
		return err
	}
	session := issuanceSession{root: m, project: true}
	if m.deployMode == "plan" {
		_, err := planDeployment(plan, policy, &session, report)
		if err == nil {
			report.Status = "planned"
		}
		return err
	}

	state, err := deploymentStateFor(m.issuer.baseDir, plan)
	if err != nil {
		return err
	}
	unlock, err := lockCAStateContext(ctx, filepath.Join(state.dir, "lock"))
	if err != nil {
		return err
	}
	defer unlock()
	journal, err := state.readJournal()
	if err != nil {
		return err
	}
	if journal != nil {
		report.Status = "recovery_required"
		if journal.Complete {
			if err := state.clear(); err != nil {
				return err
			}
			journal = nil
			report.Status = "cleaned"
		}
	} else if err := state.clear(); err != nil {
		// A process can stop after writing the backups but before its
		// journal. No project outputs have changed in that case.
		return err
	}
	if m.deployMode == "recover" && journal == nil {
		if report.Status != "cleaned" {
			report.Status = "nothing_to_recover"
		}
		return nil
	}
	if m.deployMode == "apply" && journal != nil {
		return fmt.Errorf("an interrupted deployment needs -deploy-project recover")
	}

	var paths []string
	for _, pair := range plan.pairs {
		paths = append(paths, pair.output.paths()...)
	}
	unlockOutputs, err := fileio.LockPEMOutputsContext(ctx, paths)
	if err != nil {
		return err
	}
	defer unlockOutputs()
	if journal != nil {
		return m.recoverDeployment(ctx, plan, policy, run, state, journal, report)
	}
	report.Status = "failed"
	return m.applyDeployment(ctx, plan, policy, run, state, &session, report)
}

func composeDeploymentPlan(plan projectPlan) (projectPlan, error) {
	if plan.version < 4 || plan.composeFile == "" {
		return plan, fmt.Errorf("-deploy-project requires schema_version 4 or later and compose_file")
	}
	info, err := fileio.InspectOutput(plan.composeFile)
	if err != nil {
		return plan, err
	}
	if info == nil {
		return plan, fmt.Errorf("Compose file %q does not exist", plan.composeFile)
	}
	var pairs []projectPair
	for _, pair := range plan.pairs {
		if pair.composeService == "" {
			continue
		}
		if len(pair.endpoints) == 0 {
			return plan, fmt.Errorf("entry %q needs at least one TLS endpoint for Compose deployment", pair.id)
		}
		for _, endpoint := range pair.endpoints {
			host, _, err := net.SplitHostPort(endpoint.Address)
			if err != nil || !(strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()) {
				return plan, fmt.Errorf("entry %q needs a loopback TLS address for Compose deployment", pair.id)
			}
			if endpoint.clientEntry != "" {
				return plan, fmt.Errorf("entry %q uses mTLS, which is unavailable in Compose deployment", pair.id)
			}
		}
		pairs = append(pairs, pair)
	}
	if len(pairs) == 0 {
		return plan, fmt.Errorf("project declares no compose_service entries")
	}
	plan.pairs = pairs
	return plan, nil
}

func planDeployment(plan projectPlan, policy projectPathPolicy, session *issuanceSession, report *deploymentReport) ([]projectPair, error) {
	results, err := plan.issuanceResults(session, policy, true)
	var changed []projectPair
	for i, result := range results {
		pair := plan.pairs[i]
		report.Entries = append(report.Entries, deploymentEntry{issuanceResult: result, Service: pair.composeService})
		if requiresIssuance(result) {
			changed = append(changed, pair)
			if !slices.Contains(report.Services, pair.composeService) {
				report.Services = append(report.Services, pair.composeService)
			}
		}
	}
	return changed, err
}

func (m *mkcert) applyDeployment(ctx context.Context, plan projectPlan, policy projectPathPolicy, run composeCommand, state deploymentState, session *issuanceSession, report *deploymentReport) error {
	changed, err := planDeployment(plan, policy, session, report)
	if err != nil {
		return err
	}
	rotation := m.activeDeploymentRotation()
	if len(changed) == 0 {
		report.Verification, err = m.verifyDeployment(ctx, plan, policy, session.ca, nil, false)
		if err != nil {
			return fmt.Errorf("verify unchanged Compose endpoints: %w", err)
		}
		report.Status = "unchanged"
		if rotation != nil {
			compose, err := prepareProjectCompose(ctx, plan, run)
			if err != nil {
				return err
			}
			return m.issuer.withCurrentIssuer(session.ca, func() error {
				return report.recordDeploymentReceipt(state, plan, compose, *rotation)
			})
		}
		return nil
	}
	for _, entry := range report.Entries {
		if entry.Action == "create" {
			return fmt.Errorf("entry %q needs an existing PEM pair; issue certificates and start the Compose services first", entry.ID)
		}
	}
	if session.ca == nil {
		return fmt.Errorf("a local issuing CA is required; run mkcert -install first")
	}
	affected := deploymentAffectedPlan(plan, report.Services)
	compose, err := prepareProjectCompose(ctx, affected, run)
	if err != nil {
		return err
	}
	if err := compose.requireRunning(ctx, report.Services); err != nil {
		return err
	}
	var previous *x509.Certificate
	if rotation != nil {
		previous, err = rotationCA(rotation.OldDir, rotation.OldSHA256, false, true)
		if err != nil {
			return fmt.Errorf("load previous CA for Compose migration: %w", err)
		}
	}
	if baseline, err := m.verifyDeployment(ctx, affected, policy, session.ca, nil, false, previous); err != nil {
		report.Verification = baseline
		return fmt.Errorf("verify currently served certificates before deployment: %w", err)
	}
	scope, err := deploymentScope(plan)
	if err != nil {
		return err
	}
	journal := deploymentJournal{Version: 1, Scope: scope, ComposeRevision: compose.revision, CA: session.ca.Raw}
	if previous != nil {
		journal.PreviousCA = previous.Raw
	}
	backups := make(map[string]deploymentBackup, len(changed))
	var staged []deploymentReplacement
	signer, err := m.loadCAKey()
	if err != nil {
		return err
	}
	for _, pair := range changed {
		backup, err := snapshotDeploymentPair(policy, pair)
		if err != nil {
			return err
		}
		spec := pair.spec
		for _, endpoint := range pair.endpoints {
			if err := spec.template.VerifyHostname(endpoint.Name); err != nil {
				return fmt.Errorf("replacement for entry %q does not cover endpoint %q: %w", pair.id, endpoint.label, err)
			}
		}
		if err := certificate.SetLeafValidity(&spec.template, session.ca, time.Now(), spec.days); err != nil {
			return err
		}
		files, err := signedCertificateFiles(pair.output, &spec.template, session.ca, signer, spec.ecdsa)
		if err != nil {
			return err
		}
		change := deploymentChange{ID: pair.id}
		for i := range backup {
			change.Previous[i], change.Next[i] = certificate.Fingerprint(backup[i].Data), certificate.Fingerprint(files[i].Data)
			files[i].Mode = backup[i].Mode
		}
		backups[pair.id] = backup
		journal.Changes = append(journal.Changes, change)
		staged = append(staged, deploymentReplacement{pair: pair, change: change, files: files})
	}

	return m.issuer.withCurrentIssuer(session.ca, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := state.begin(journal, backups); err != nil {
			return err
		}
		report.Status = "recovery_required"
		err := m.publishDeployment(ctx, affected, policy, compose, session.ca, staged, report)
		if err != nil {
			// Recover even after cancellation. An interrupted recovery keeps
			// its journal and can be repeated explicitly.
			var restoreErr error
			report.Rollback, restoreErr = m.restoreDeployment(context.Background(), plan, policy, run, state, &journal)
			if restoreErr != nil {
				return errors.Join(err, fmt.Errorf("restore previous deployment: %w; rerun -deploy-project recover", restoreErr))
			}
			report.Status = "rolled_back"
			return err
		}
		if err := state.finish(journal); err != nil {
			return err
		}
		report.Status = "applied"
		if rotation != nil {
			return report.recordDeploymentReceipt(state, plan, compose, *rotation)
		}
		return nil
	})
}

func (m *mkcert) publishDeployment(ctx context.Context, plan projectPlan, policy projectPathPolicy, compose projectCompose, ca *x509.Certificate, staged []deploymentReplacement, report *deploymentReport) error {
	pins := make(map[string]string, len(staged))
	for _, replacement := range staged {
		pair := replacement.pair
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := addDeploymentLeafPin(pins, pair.id, replacement.files[0].Data); err != nil {
			return err
		}
		current, err := readDeploymentPair(policy, pair)
		if err != nil {
			return err
		}
		for n, file := range current {
			if certificate.Fingerprint(file.Data) != replacement.change.Previous[n] {
				return fmt.Errorf("entry %q changed after preparing deployment", pair.id)
			}
		}
		if err := fileio.WritePEMPair(replacement.files, false); err != nil {
			return fmt.Errorf("publish entry %q: %w", pair.id, err)
		}
	}
	if err := compose.restart(ctx, report.Services); err != nil {
		return err
	}
	var err error
	report.Verification, err = m.verifyDeployment(ctx, plan, policy, ca, pins, true)
	return err
}

func addDeploymentLeafPin(pins map[string]string, id string, data []byte) error {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("entry %q has no deployment certificate", id)
	}
	pins[id] = certificate.Fingerprint(block.Bytes)
	return nil
}

func (m *mkcert) verifyDeployment(ctx context.Context, plan projectPlan, policy projectPathPolicy, ca *x509.Certificate, pins map[string]string, wait bool, overlap ...*x509.Certificate) (*projectTLSReport, error) {
	report := &projectTLSReport{SchemaVersion: 1, Status: "failed", ExpectedCA: certificate.Fingerprint(ca.Raw), Results: []verification.Result{}}
	verifier := *m
	verifier.verifyWait = wait
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if len(overlap) != 0 && overlap[0] != nil {
		roots.AddCert(overlap[0])
		report.AlternateCA = certificate.Fingerprint(overlap[0].Raw)
	}
	return report, verifier.verifyProjectTLSPlanContext(ctx, plan, policy, roots, pins, report)
}

func deploymentAffectedPlan(plan projectPlan, services []string) projectPlan {
	var affected []projectPair
	for _, pair := range plan.pairs {
		if slices.Contains(services, pair.composeService) {
			affected = append(affected, pair)
		}
	}
	plan.pairs = affected
	return plan
}

func deploymentScope(plan projectPlan) (string, error) {
	endpoints, err := projectRetirementScope(plan)
	if err != nil {
		return "", err
	}
	scope := [][]string{{plan.composeFile, endpoints}}
	for _, pair := range plan.pairs {
		scope = append(scope, []string{pair.id, pair.composeService, pair.output.file, pair.output.keyFile})
	}
	data, err := json.Marshal(scope)
	return certificate.Fingerprint(data), err
}

func snapshotDeploymentPair(policy projectPathPolicy, pair projectPair) (deploymentBackup, error) {
	backup, err := readDeploymentPair(policy, pair)
	if err != nil {
		return backup, err
	}
	if _, err := tls.X509KeyPair(backup[0].Data, backup[1].Data); err != nil {
		return backup, fmt.Errorf("entry %q has no usable previous PEM pair: %w", pair.id, err)
	}
	return backup, nil
}
