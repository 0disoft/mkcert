package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"path/filepath"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

func (m *mkcert) retireReadyRotation(base string, snapshot rotationState, report rotationReport, run composeCommand) (rotationReport, error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	next, err := rotationCA(snapshot.NextDir, snapshot.NextSHA, false, true)
	if err != nil {
		return report, err
	}
	verifier := *m
	verifier.CAROOT, verifier.rotationDirs = snapshot.NextDir, snapshot.generationDirs()
	plan, policy, err := verifier.prepareProjectTLSVerification(false)
	if err != nil {
		return report, err
	}
	if plan.version < 5 || len(plan.nodeProbes) == 0 {
		return report, fmt.Errorf("-require-project-ready requires schema_version 5 and node_probes")
	}
	deployed, err := composeDeploymentPlan(plan)
	if err != nil {
		return report, err
	}
	state, err := deploymentStateFor(base, deployed)
	if err != nil {
		return report, err
	}
	// Acquire the project and output locks in the same order as deployment.
	// Keep them through the final CA-state lock and trust removal.
	unlock, err := lockCAStateContext(ctx, filepath.Join(state.dir, "lock"))
	if err != nil {
		return report, err
	}
	defer unlock()
	var paths []string
	for _, pair := range plan.pairs {
		paths = append(paths, pair.output.paths()...)
	}
	unlockOutputs, err := fileio.LockPEMOutputsContext(ctx, paths)
	if err != nil {
		return report, err
	}
	defer unlockOutputs()

	journal, err := state.readJournal()
	if err != nil {
		return report, err
	}
	if journal != nil {
		return report, fmt.Errorf("a Compose deployment still needs recovery or cleanup")
	}
	receipt, err := state.readReceipt()
	if errors.Is(err, os.ErrNotExist) {
		return report, fmt.Errorf("missing verified Compose deployment for the next CA; run -deploy-project apply")
	}
	if err != nil {
		return report, fmt.Errorf("read Compose deployment receipt: %w", err)
	}
	compose, config, err := verifier.retirementCompose(ctx, deployed, run)
	if err != nil {
		return report, err
	}
	deployment, err := deploymentScope(deployed)
	if err != nil {
		return report, err
	}
	if !receipt.matches(snapshot, deployment, compose.revision) {
		return report, fmt.Errorf("Compose deployment receipt does not match this CA rotation and configuration; run -deploy-project apply")
	}
	pins, err := verifyRetirementOutputs(plan, policy, receipt)
	if err != nil {
		return report, err
	}
	report.DeploymentReceiptVerified = true

	// The guarded mode verifies unauthenticated rejection for every mTLS
	// endpoint. The caller still opts into presenting client credentials.
	verifier.requireClientCert = m.requireClientCert || plan.hasMTLSEndpoints()
	scope, err := readinessRetirementScope(plan, receipt, verifier.requireClientCert)
	if err != nil {
		return report, err
	}
	if snapshot.RetirementScope != "" && snapshot.RetirementScope != scope {
		return report, fmt.Errorf("resume retirement with the original project readiness scope")
	}

	report.ServiceVerification, err = verifier.verifyDeployment(ctx, plan, policy, next, pins, true)
	if err != nil {
		report.ServiceVerification.Detail = err.Error()
		return report, err
	}
	report.NodeVerification = newNodeProbeResults(plan.nodeProbes, pins)
	nodeCtx, cancel := context.WithTimeout(ctx, m.verifyTLSTimeout)
	err = verifyNodeProbeResults(nodeCtx, compose, config, report.NodeVerification)
	cancel()
	if err != nil {
		return report, err
	}
	recheck := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, currentPolicy, err := verifier.prepareProjectTLSVerification(false)
		if err != nil {
			return err
		}
		currentScope, err := readinessRetirementScope(current, receipt, verifier.requireClientCert)
		if err != nil {
			return err
		}
		if currentScope != scope {
			return fmt.Errorf("project readiness scope changed during verification; rerun retirement")
		}
		currentCompose, err := composeDeploymentPlan(current)
		if err != nil {
			return err
		}
		resolved, _, err := verifier.retirementCompose(ctx, currentCompose, run)
		if err != nil {
			return err
		}
		if resolved.revision != compose.revision {
			return fmt.Errorf("Compose configuration changed during verification; rerun retirement")
		}
		currentPins, err := verifyRetirementOutputs(current, currentPolicy, receipt)
		if err != nil {
			return err
		}
		if !maps.Equal(currentPins, pins) {
			return fmt.Errorf("project certificates changed during verification; rerun retirement")
		}
		return ctx.Err()
	}
	return m.finishVerifiedRetirement(base, snapshot, report, scope, recheck)
}

func (m *mkcert) retirementCompose(ctx context.Context, plan projectPlan, run composeCommand) (projectCompose, managed.ComposeConfiguration, error) {
	ctx, cancel := context.WithTimeout(ctx, m.verifyTLSTimeout)
	defer cancel()
	compose, config, err := resolveProjectCompose(ctx, plan.composeFile, run)
	if err == nil {
		err = validateComposeBindings(plan, config)
	}
	return compose, config, err
}

func verifyRetirementOutputs(plan projectPlan, policy projectPathPolicy, receipt deploymentReceipt) (map[string]string, error) {
	pins := make(map[string]string)
	validator := policy.validator()
	for _, pair := range plan.pairs {
		if len(pair.endpoints) == 0 {
			continue
		}
		_, sha, err := loadProjectLeaf(&validator, pair.output, false)
		if err != nil {
			return nil, err
		}
		if pair.composeService != "" {
			if sha != receipt.Leaves[pair.id] {
				return nil, fmt.Errorf("missing or stale Compose deployment evidence for entry %q; run -deploy-project apply", pair.id)
			}
			if _, err := snapshotDeploymentPair(policy, pair); err != nil {
				return nil, err
			}
		}
		pins[pair.id] = sha
	}
	return pins, nil
}

func readinessRetirementScope(plan projectPlan, receipt deploymentReceipt, strictMTLS bool) (string, error) {
	project, err := deploymentScope(plan)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(struct {
		Project    string
		Compose    string
		Issuer     string
		Activation uint64
		Node       []nodeProbe
		StrictMTLS bool
	}{project, receipt.ComposeRevision, receipt.Issuer, receipt.Revision, plan.nodeProbes, strictMTLS})
	if err != nil {
		return "", err
	}
	return certificate.Fingerprint(data), nil
}
