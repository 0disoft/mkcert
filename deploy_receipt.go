package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type deploymentReceipt struct {
	Version         int               `json:"schema_version"`
	Generation      int               `json:"generation"`
	Revision        uint64            `json:"activation_revision"`
	Issuer          string            `json:"issuer_fingerprint_sha256"`
	Scope           string            `json:"deployment_scope_sha256"`
	ComposeRevision string            `json:"compose_sha256"`
	Leaves          map[string]string `json:"leaf_sha256_by_entry"`
}

func (m *mkcert) activeDeploymentRotation() *rotationState {
	if len(m.issuer.rotations) == 1 {
		state := &m.issuer.rotations[0]
		if state.Version == 2 && state.Phase == "active" {
			return state
		}
	}
	return nil
}

func (s deploymentState) receiptPath() string { return filepath.Join(s.dir, "receipt.json") }

func (s deploymentState) readReceipt() (deploymentReceipt, error) {
	var receipt deploymentReceipt
	if err := readCAState(s.receiptPath(), &receipt); err != nil {
		return receipt, err
	}
	if receipt.Version != 1 || receipt.Generation < 1 || receipt.Revision == 0 || len(receipt.Leaves) == 0 {
		return receipt, fmt.Errorf("invalid Compose deployment receipt")
	}
	return receipt, nil
}

func (r *deploymentReport) recordDeploymentReceipt(state deploymentState, plan projectPlan, compose projectCompose, rotation rotationState) error {
	scope, err := deploymentScope(plan)
	if err != nil {
		return err
	}
	receipt := deploymentReceipt{
		Version: 1, Generation: rotation.Generation, Revision: rotation.Revision, Issuer: rotation.NextSHA,
		Scope: scope, ComposeRevision: compose.revision, Leaves: make(map[string]string),
	}
	previous, err := state.readReceipt()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read previous Compose deployment receipt: %w", err)
	}
	if previous.matches(rotation, scope, compose.revision) {
		receipt.Leaves = previous.Leaves
	}
	if r.Verification == nil || r.Verification.Status != "verified" || r.Verification.ExpectedCA != rotation.NextSHA {
		return fmt.Errorf("Compose deployment did not verify against the active next CA")
	}
	for _, result := range r.Verification.Results {
		receipt.Leaves[result.ProjectID] = result.ServerSHA256
	}
	if err := writeCAState(state.receiptPath(), receipt); err != nil {
		return fmt.Errorf("record verified Compose deployment; rerun -deploy-project apply: %w", err)
	}
	r.ReceiptRecorded = true
	return nil
}

func (r deploymentReceipt) matches(rotation rotationState, scope, composeRevision string) bool {
	revisionMatches := r.Revision == rotation.Revision
	if rotation.Phase == "retiring" {
		// The saved retirement scope also binds the activation revision.
		revisionMatches = r.Revision < rotation.Revision
	}
	return r.Generation == rotation.Generation && revisionMatches && r.Issuer == rotation.NextSHA &&
		r.Scope == scope && r.ComposeRevision == composeRevision
}
