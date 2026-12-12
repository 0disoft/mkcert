package app

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/managed/transition"
)

// A rollout owns one plan, reservation and candidate. Its targets may be
// live at different times, but only a fully verified project can commit.
func (s managedStore) advanceRollout(ctx context.Context, run composeCommand, state *managed.Authority, p *managedPlan, action, id string, report *managedReport) error {
	if !p.currentFor(*state) || p.Current != state.Current || p.OldCA != state.Previous {
		return fmt.Errorf("rollout is stale")
	}
	if action == "rollback" {
		change, err := transition.DestinationRollback(id, p.Rollout[id], state.LookupProject(p.Project).Pending == p.ID)
		if err != nil || !change {
			return err
		}
		// Any previous proofs predate this change to the live generation.
		p.Phase, p.Evidence = "staged", nil
		return s.restoreDestination(ctx, run, p, id, report)
	}
	input, err := s.checkedPlanProject(*state, *p)
	if err != nil {
		return err
	}
	cfg := input.config
	if cfg.Version < 7 || len(cfg.Deployments) < 2 {
		return fmt.Errorf("progressive rollout requires multiple v7, v8 or v9 deployments")
	}
	if id != "" && !slices.ContainsFunc(cfg.Deployments, func(d managed.Destination) bool { return d.ID == id }) {
		return fmt.Errorf("unknown deployment %q", id)
	}
	if p.needsOverlapTrust(cfg) {
		if cfg.Rollout == nil {
			return fmt.Errorf("mTLS overlap requires a whole-project deployment or a declared rollout policy")
		}
		if err := checkRotationPolicy(input, p.Previous); err != nil {
			return err
		}
	}
	if p.Previous != nil && (p.Previous.ComposeFile != p.ComposeFile || p.Previous.ComposeID != input.composeID || p.Previous.ComposeName != p.ComposeName) {
		return fmt.Errorf("changing Compose destinations requires a whole-project deployment")
	}
	for target, phase := range p.Rollout {
		if phase == "restoring" && cfg.Rollout == nil {
			return fmt.Errorf("finish rollback --deployment %s before advancing", target)
		}
	}
	ca, err := s.deploymentCA(p.Current)
	if err != nil {
		return err
	}
	if state.LookupProject(p.Project).Pending != p.ID {
		if err := s.reservePlan(state, p); err != nil {
			return err
		}
	}
	if p.Deployment == nil {
		d, err := s.stageDeployment(p, input, ca)
		if err != nil {
			return err
		}
		p.Deployment, p.Phase = d, "staged"
		p.Rollout = make(map[string]string, len(cfg.Deployments))
		for _, dest := range cfg.Deployments {
			p.Rollout[dest.ID] = "pending"
		}
		if err := s.savePlan(p); err != nil {
			return err
		}
	}
	d := p.Deployment
	if d.Issuer != p.Current || d.ProjectDigest != input.digest || d.ComposeID != input.composeID || !reflect.DeepEqual(d.Outputs, input.outputs) {
		return fmt.Errorf("rollout candidate differs from the planned destinations")
	}
	if err := s.verifyArtifact(*d, cfg, ca); err != nil {
		return err
	}
	if p.needsOverlapTrust(cfg) {
		compose, rendered, err := p.checkedCompose(ctx, run)
		if err != nil {
			return err
		}
		checks, err := prepareManagedVerification(cfg.DestinationChecks(d.ComposeID))
		if err != nil {
			return err
		}
		if err := s.applyOverlapTrust(ctx, compose, rendered, p, cfg, checks, report); err != nil {
			return err
		}
	}
	apply := func(dest managed.Destination) error {
		if p.Rollout[dest.ID] == "verified" {
			return nil
		}
		var err error
		if err := ctx.Err(); err != nil {
			return err
		}
		var compose projectCompose
		var rendered managed.ComposeConfiguration
		var out managed.FileOutput
		if dest.Kind == "compose" {
			compose, rendered, err = p.checkedCompose(ctx, run)
			if err != nil {
				return err
			}
		} else {
			out, err = rolloutOutput(d, dest.ID)
			if err != nil {
				return err
			}
			if err := s.updateFileManifest(out.Directory, p.Project, true, nil); err != nil {
				return err
			}
		}
		p.Rollout[dest.ID] = "applying"
		if err := s.savePlan(p); err != nil {
			return err
		}
		if dest.Kind == "compose" {
			err = s.convergeCompose(ctx, compose, *d, cfg.Targets, d.Services, p.Timeout)
		} else {
			scoped := *p
			scoped.Deployment = fileView(d, out)
			err = s.stageFileManifest(&scoped, scoped.Deployment, "staged")
		}
		if err == nil {
			err = s.verifyManagedDeployment(ctx, compose, rendered, *d, cfg.DestinationChecks(dest.ID), ca, p.Timeout, report)
		}
		if err != nil {
			return fmt.Errorf("deployment %q: %w", dest.ID, err)
		}
		p.Rollout[dest.ID] = "verified"
		return s.savePlan(p)
	}
	if cfg.Rollout != nil {
		if err := s.runStages(ctx, run, state, p, cfg, ca, report, apply); err != nil {
			return err
		}
	} else {
		for _, dest := range cfg.Deployments {
			if id == "" || dest.ID == id {
				if err := apply(dest); err != nil {
					return err
				}
			}
		}
	}
	for _, dest := range cfg.Deployments {
		if p.Rollout[dest.ID] != "verified" {
			return nil
		}
	}
	// Run all checks together and use the normal proof and publication gates.
	return s.applyPlan(ctx, run, state, p, report)
}

func rolloutOutput(d *managed.Deployment, id string) (managed.FileOutput, error) {
	for _, out := range d.Outputs {
		if out.ID == id {
			return out, nil
		}
	}
	return managed.FileOutput{}, fmt.Errorf("missing file deployment %q", id)
}

func (s managedStore) restoreRollout(ctx context.Context, run composeCommand, p *managedPlan, report *managedReport) error {
	ids := p.Deployment.DestinationIDs()
	if p.Policy != nil {
		ids = nil
		for _, stage := range p.Policy.Stages {
			ids = append(ids, stage.Deployments...)
		}
		slices.Reverse(ids)
	}
	for _, id := range ids {
		switch p.Rollout[id] {
		case "pending", "restored":
			continue
		}
		if err := s.restoreDestination(ctx, run, p, id, report); err != nil {
			return err
		}
	}
	// The old-only bundle is safe again once every switched leaf is restored.
	if p.Overlap != nil {
		return s.restoreComposeTrust(ctx, run, p, p.Previous, report)
	}
	return nil
}

func (s managedStore) restoreDestination(ctx context.Context, run composeCommand, p *managedPlan, id string, report *managedReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d, old := p.Deployment, p.Previous
	p.Rollout[id] = "restoring"
	if err := s.savePlan(p); err != nil {
		return err
	}
	// Scope a copy to one destination. Keep all leaf pins and immutable
	// artifacts for verification of the previous generation.
	scoped := *p
	candidate := *d
	scoped.Deployment = &candidate
	var previous managed.Deployment
	if old != nil {
		previous = *old
		scoped.Previous = &previous
	}
	scoped.Overlap = nil
	if id == d.ComposeID {
		if p.Overlap != nil {
			previous = *p.Overlap
			scoped.Previous = &previous
		}
		candidate.Outputs = nil
		previous.Outputs = nil
	} else {
		out, err := rolloutOutput(d, id)
		if err != nil {
			return err
		}
		candidate.Outputs = []managed.FileOutput{out}
		scoped.ComposeFile, candidate.ComposeFile, previous.ComposeFile = "", "", ""
		if fileView(old, out) == nil {
			scoped.Previous = nil
		}
	}
	if err := s.restoreManagedDeployment(ctx, run, &scoped, id, report); err != nil {
		return err
	}
	if id != d.ComposeID {
		if err := s.publishOutputs(&scoped, scoped.Previous, "reverting", true); err != nil {
			return err
		}
	}
	p.Rollout[id] = "restored"
	return s.savePlan(p)
}

func (p managedPlan) validRollout() bool {
	if p.Rollout == nil {
		return true
	}
	if p.Version != 3 || p.Kind != "deploy" || p.Deployment == nil || p.Grouped || len(p.Rollout) < 2 {
		return false
	}
	if p.Overlap != nil {
		if p.Policy == nil || !slices.Equal(p.Deployment.TrustRoots, []string{p.Current, p.OldCA}) {
			return false
		}
		if p.Previous == nil || p.OldCA == "" || p.Previous.Issuer != p.OldCA || p.Overlap.Issuer != p.OldCA || p.Overlap.ProjectDigest != p.Digest || p.Overlap.ComposeID == "" || p.Overlap.ComposeID != p.Deployment.ComposeID || !slices.Equal(p.Overlap.TrustRoots, []string{p.OldCA, p.Current}) || !reflect.DeepEqual(p.Overlap.Leaves, p.Previous.Leaves) {
			return false
		}
		if !p.OverlapReady {
			for _, phase := range p.Rollout {
				if phase != "pending" {
					return false
				}
			}
		}
	}
	ids := p.Deployment.DestinationIDs()
	if len(ids) != len(p.Rollout) {
		return false
	}
	for _, id := range ids {
		switch p.Rollout[id] {
		case "verified":
		case "pending", "applying", "restoring", "restored":
			if p.Phase != "staged" && p.Phase != "reverting" && p.Phase != "reverted" && p.Phase != "rolled_back" {
				return false
			}
		default:
			return false
		}
	}
	return true
}
