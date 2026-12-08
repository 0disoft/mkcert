package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type managedPlan struct {
	Version       int                  `json:"schema_version"`
	ID            string               `json:"id"`
	Kind          string               `json:"operation"`
	Phase         string               `json:"phase"`
	Revision      uint64               `json:"authority_revision"`
	Project       string               `json:"project_id"`
	Digest        string               `json:"project_sha256"`
	Current       string               `json:"issuer_sha256"`
	OldCA         string               `json:"previous_ca_sha256,omitempty"`
	Timeout       time.Duration        `json:"timeout_ns"`
	ComposeFile   string               `json:"compose_file,omitempty"`
	ComposeName   string               `json:"compose_name,omitempty"`
	ComposeDigest string               `json:"compose_sha256,omitempty"`
	Previous      *managedDeployment   `json:"previous_deployment,omitempty"`
	Deployment    *managedDeployment   `json:"staged_deployment,omitempty"`
	Removals      []managedTrustChange `json:"trust_changes,omitempty"`
	TLS           *projectTLSReport    `json:"verified_tls,omitempty"`
	Node          []nodeProbeResult    `json:"verified_node,omitempty"`
}

type managedTrustChange struct {
	Location trustLocation `json:"location"`
	Status   string        `json:"status"`
}

func (s managedStore) loadPlan(id string) (managedPlan, error) {
	var p managedPlan
	if !operationID.MatchString(id) {
		return p, fmt.Errorf("invalid plan ID")
	}
	if err := readCAState(s.planPath(id), &p); err != nil {
		return p, err
	}
	if p.Version != 1 || p.ID != id || (p.Kind != "deploy" && p.Kind != "retire") || p.Revision == 0 ||
		!managedID.MatchString(p.Project) || !managedFingerprint(p.Digest) || !managedFingerprint(p.Current) || p.Timeout <= 0 ||
		(p.OldCA != "" && !managedFingerprint(p.OldCA)) || (p.Kind == "retire" && p.OldCA == "") ||
		(p.Previous != nil && !validManagedDeployment(p.Previous)) || (p.Deployment != nil && !validManagedDeployment(p.Deployment)) ||
		(p.ComposeFile != "" && (!filepath.IsAbs(p.ComposeFile) || !composeServiceName.MatchString(p.ComposeName) || !managedFingerprint(p.ComposeDigest))) {
		return p, fmt.Errorf("invalid managed plan")
	}
	switch p.Phase {
	case "planned", "staged", "removing", "verified", "complete", "reverting", "reverted", "rolled_back":
	default:
		return p, fmt.Errorf("invalid managed plan phase %q", p.Phase)
	}
	return p, nil
}

func (s managedStore) planPath(id string) string {
	return filepath.Join(s.dir, "plans", id+".json")
}

func (s managedStore) savePlan(p *managedPlan) error {
	path := s.planPath(p.ID)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return writeCAState(path, p)
}

func (s managedStore) plan(ctx context.Context, run composeCommand, state managedAuthority, kind string, timeout time.Duration, report *managedReport) error {
	input, err := s.registeredProject(state)
	if err != nil {
		return err
	}
	p := managedPlan{
		Version: 1, ID: newOperationID(), Kind: kind, Phase: "planned", Revision: state.Revision,
		Project: input.config.ID, Digest: input.digest, Current: state.Current, OldCA: state.Previous,
		Timeout: timeout, Previous: state.Deployment,
	}
	if input.composeFile != "" {
		name := ""
		if state.Deployment != nil {
			name = state.Deployment.ComposeName
		}
		compose, config, err := managedComposeConfig(ctx, run, input.composeFile, name, timeout)
		if err != nil {
			return err
		}
		if err := validateManagedServices(input, config); err != nil {
			return err
		}
		p.ComposeFile, p.ComposeName, p.ComposeDigest = input.composeFile, compose.name, compose.revision
	}
	if kind == "retire" {
		if err := p.validateRetirement(state, input); err != nil {
			return err
		}
	}
	if err := s.savePlan(&p); err != nil {
		return err
	}
	report.Plan, report.PlanID, report.Phase = &p, p.ID, p.Phase
	return nil
}

func (p managedPlan) validateRetirement(state managedAuthority, input managedProjectInput) error {
	d := state.Deployment
	if p.OldCA == "" || p.OldCA != state.Previous || d == nil || d.Issuer != state.Current ||
		d.ProjectDigest != input.digest || d.ComposeDigest != p.ComposeDigest ||
		d.ComposeName != p.ComposeName || d.ComposeFile != p.ComposeFile {
		return fmt.Errorf("retirement needs an active rotation and a verified deployment of this project configuration from the current CA")
	}
	return input.retirementCoverage()
}

func (s managedStore) runPlan(ctx context.Context, run composeCommand, state *managedAuthority, id, action string, report *managedReport) error {
	p, err := s.loadPlan(id)
	if err != nil {
		return err
	}
	report.Plan, report.PlanID, report.Phase = &p, p.ID, p.Phase
	defer func() { report.Phase = p.Phase }()

	if state.Pending != "" && state.Pending != p.ID {
		return fmt.Errorf("plan %s must finish before running %s", state.Pending, p.ID)
	}
	if state.Project == nil || state.Project.ID != p.Project {
		return fmt.Errorf("the managed project for this plan is unavailable")
	}
	if state.Pending == "" && state.Last == p.ID {
		if p.Phase == "verified" || p.Phase == "reverted" {
			return s.finalizePlan(&p)
		}
		if p.Phase == "rolled_back" || (p.Phase == "complete" && action != "rollback") {
			return nil
		}
		// Only the latest, unchanged completed plan can be compensated.
		if state.Revision != p.Revision+1 {
			return fmt.Errorf("authority changed after this plan completed")
		}
		if action == "rollback" || p.Phase == "reverting" {
			return s.beginRollback(ctx, run, state, &p, report)
		}
	}
	if state.Revision != p.Revision || p.Current != state.Current {
		return fmt.Errorf("plan is stale; create a new plan")
	}
	if action == "rollback" || p.Phase == "reverting" || p.Phase == "reverted" {
		if state.Pending == "" {
			return fmt.Errorf("only an applied plan can be rolled back")
		}
		return s.beginRollback(ctx, run, state, &p, report)
	}
	if action == "resume" && state.Pending == "" {
		return fmt.Errorf("the plan has not been applied")
	}
	if p.Phase == "verified" {
		return s.commitPlan(state, &p)
	}

	input, err := s.registeredProject(*state)
	if err != nil {
		return err
	}
	if input.digest != p.Digest || input.composeFile != p.ComposeFile {
		return fmt.Errorf("project configuration changed after planning")
	}
	if _, _, err := p.checkedCompose(ctx, run); err != nil {
		return err
	}
	if p.Kind == "retire" {
		if err := p.validateRetirement(*state, input); err != nil {
			return err
		}
	}
	if state.Pending == "" {
		state.Pending = p.ID
		if err := s.save(state); err != nil {
			return err
		}
	}

	switch p.Kind {
	case "deploy":
		err = s.applyDeploymentPlan(ctx, run, &p, input, report)
	case "retire":
		err = s.applyRetirementPlan(ctx, run, state, &p, input, report)
	}
	if err != nil {
		return fmt.Errorf("%w; plan %s can be resumed or rolled back", err, p.ID)
	}
	if p.Kind == "deploy" {
		current, err := s.registeredProject(*state)
		if err != nil {
			return err
		}
		if current.digest != p.Digest || current.composeFile != p.ComposeFile {
			return fmt.Errorf("project changed during deployment; resume or roll back the plan")
		}
	}
	p.TLS, p.Node = report.TLS, report.Node
	p.Phase = "verified"
	if err := s.savePlan(&p); err != nil {
		return err
	}
	return s.commitPlan(state, &p)
}

func (s managedStore) commitPlan(state *managedAuthority, p *managedPlan) error {
	if state.Pending != p.ID {
		return fmt.Errorf("planned operation is not reserved")
	}
	switch {
	case p.Phase == "reverted" && p.Kind == "deploy":
		state.Deployment = p.Previous
	case p.Phase == "reverted" && p.Kind == "retire":
		state.Previous = p.OldCA
		if n := len(state.History); n > 0 && state.History[n-1] == p.OldCA {
			state.History = state.History[:n-1]
		}
	case p.Kind == "deploy":
		state.Deployment = p.Deployment
	case p.Kind == "retire":
		state.History = append(state.History, state.Previous)
		state.Previous = ""
	}
	state.Pending, state.Last = "", p.ID
	state.Revision++
	if err := s.save(state); err != nil {
		return err
	}
	return s.finalizePlan(p)
}

func (s managedStore) finalizePlan(p *managedPlan) error {
	if p.Phase == "reverted" {
		p.Phase = "rolled_back"
	} else {
		p.Phase = "complete"
	}
	return s.savePlan(p)
}

func (s managedStore) beginRollback(ctx context.Context, run composeCommand, state *managedAuthority, p *managedPlan, report *managedReport) error {
	if p.Phase == "reverted" {
		return s.commitPlan(state, p)
	}
	// Persist intent before attempting compensation, so resume cannot
	// accidentally re-apply a plan whose rollback was interrupted.
	if p.Phase != "reverting" {
		p.Phase = "reverting"
		if err := s.savePlan(p); err != nil {
			return err
		}
	}
	if state.Pending == "" {
		state.Pending = p.ID
		if err := s.save(state); err != nil {
			return err
		}
	}
	var err error
	if p.Kind == "deploy" {
		err = s.restoreManagedDeployment(ctx, run, *p, report)
	} else {
		err = s.restoreManagedTrust(p, report)
	}
	if err != nil {
		return err
	}
	p.Phase = "reverted"
	if err := s.savePlan(p); err != nil {
		return err
	}
	return s.commitPlan(state, p)
}

func writeNewManagedFile(path string, data []byte, mode os.FileMode) error {
	unlock, err := lockPEMOutputs([]string{path})
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return fmt.Errorf("output %q already exists", path)
		}
		return err
	}
	return writeFiles([]outputFile{{path: path, data: data, mode: mode}})
}
