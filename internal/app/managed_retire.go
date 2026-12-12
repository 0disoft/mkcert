package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/truststore"
)

func (s managedStore) applyRetirementPlan(ctx context.Context, run composeCommand, state *managed.Authority, p *managedPlan, report *managedReport) error {
	scopes, err := p.retirementScopes(*state)
	if err != nil {
		return err
	}
	if err := s.requireExternalProofs(*state, *p, scopes); err != nil {
		return err
	}
	ca, err := s.verifyNextTrust(p.Current, appendUniqueLocations(slices.Clone(state.Location[p.OldCA]), state.Location[p.Current]))
	if err != nil {
		return err
	}
	checks := make([]managedReport, len(scopes))
	if len(scopes) > 1 {
		report.Projects = make([]managedProjectProof, len(scopes))
	}
	err = verifyRetirementScopes(ctx, scopes, p.Parallel, report.Projects, func(i int) error {
		err := s.verifyRetirementProject(ctx, run, *state, scopes[i], ca, &checks[i])
		if len(scopes) > 1 {
			check, proof := &checks[i], &report.Projects[i]
			proof.TLS, proof.Node, proof.Host = check.TLS, check.Node, check.Host
		}
		return err
	})
	if len(scopes) == 1 {
		check := checks[0]
		report.TLS, report.Node, report.Host = check.TLS, check.Node, check.Host
	}
	if err != nil {
		return err
	}
	// Recheck the frozen configuration after all live probes have stopped.
	if err := verifyRetirementScopes(ctx, scopes, p.Parallel, report.Projects, func(i int) error {
		scope := scopes[i]
		if _, err := s.checkedPlanProject(*state, scope); err != nil {
			return err
		}
		_, _, err := scope.checkedCompose(ctx, run)
		return err
	}); err != nil {
		return err
	}
	if err := s.requireExternalProofs(*state, *p, scopes); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.removeManagedTrust(p, report)
}

func verifyRetirementScopes(ctx context.Context, scopes []managedPlan, parallel int, proofs []managedProjectProof, check func(int) error) error {
	results := make([]error, len(scopes))
	finished := make([]bool, len(scopes))
	managed.ParallelJobs(ctx, len(scopes), parallel, func(i int) {
		results[i] = check(i)
		finished[i] = true
	})
	var failures []error
	for i, scope := range scopes {
		err := results[i]
		if !finished[i] {
			err = ctx.Err()
		}
		if len(proofs) > 0 {
			proofs[i].Project = scope.Project
			if err != nil {
				proofs[i].Detail = err.Error()
			}
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("project %q: %w", scope.Project, err))
		}
	}
	return errors.Join(append(failures, ctx.Err())...)
}

func (s managedStore) verifyRetirementProject(ctx context.Context, run composeCommand, state managed.Authority, p managedPlan, ca *x509.Certificate, report *managedReport) error {
	input, err := s.checkedPlanProject(state, p)
	if err != nil {
		return err
	}
	if err := p.validateRetirement(state, input); err != nil {
		return err
	}
	active := *state.LookupProject(p.Project).Deployment
	if err := s.verifyArtifact(active, input.config, ca); err != nil {
		return err
	}
	for _, out := range active.FileOutputs() {
		if err := s.inspectPublishedFile(p.Project, out, &active); err != nil {
			return err
		}
	}
	compose, config, err := p.checkedCompose(ctx, run)
	if err != nil {
		return err
	}
	return s.verifyManagedDeployment(ctx, compose, config, active, input.config, ca, p.Timeout, report)
}

func (s managedStore) removeManagedTrust(p *managedPlan, report *managedReport) error {
	path := s.trustPath(p.OldCA)
	receipt, ca, err := loadTrustReceipt(path, p.OldCA)
	if errors.Is(err, os.ErrNotExist) && p.Phase != "removing" {
		return nil
	}
	if err != nil {
		return err
	}
	selection := make(truststore.Selection)
	for _, row := range receipt.Entries {
		selection[row.Store] = true
	}
	for _, row := range p.Removals {
		selection[row.Location.Store] = true
	}
	targets := managedTargets(ca, selection, true)
	if p.Phase != "removing" {
		for _, row := range receipt.Entries {
			if row.State == "owned" {
				p.Removals = append(p.Removals, managedTrustChange{Location: row.Location, Status: "pending"})
			}
		}
		p.Phase = "removing"
		if err := s.savePlan(p); err != nil {
			return err
		}
	}
	r := publicTrustReport{Version: 1, SHA256: p.OldCA, Action: "unregister", Stores: []publicTrustResult{}}
	report.Trust = &r
	for i := range p.Removals {
		change := &p.Removals[i]
		location := change.Location
		if change.Status == "removed" || change.Status == "already_absent" {
			if receipt.owns(location) {
				if err := saveTrustOwnership(&receipt, path, location, ""); err != nil {
					return err
				}
			}
			continue
		}
		index := slices.IndexFunc(targets, func(t truststore.Target) bool { return t.PublicLocation() == location })
		if index == -1 || !receipt.owns(location) {
			return fmt.Errorf("recorded trust location %s %q is unavailable", location.Store, location.Path)
		}
		target := targets[index]
		result := target.Apply(truststore.Check, true)
		if result.State == "error" || result.Registered == nil {
			return fmt.Errorf("cannot observe recorded trust location %s %q: %s", location.Store, location.Path, result.Detail)
		}
		if *result.Registered {
			change.Status = "removing"
			if err := s.savePlan(p); err != nil {
				return err
			}
			removed := removePublicTrustTarget(target, &receipt, false)
			r.Stores = append(r.Stores, removed)
			if removed.State != "removed" && removed.State != "already_absent" {
				return fmt.Errorf("could not remove the owned CA in %s %q: %s", location.Store, location.Path, removed.Detail)
			}
		}
		if change.Status == "removing" {
			change.Status = "removed"
		} else {
			change.Status = "already_absent"
		}
		if err := s.savePlan(p); err != nil {
			return err
		}
		if err := saveTrustOwnership(&receipt, path, location, ""); err != nil {
			return err
		}
	}
	return nil
}

func (s managedStore) restoreManagedTrust(p *managedPlan, report *managedReport) error {
	var selection = make(truststore.Selection)
	for _, change := range p.Removals {
		if change.Status == "removed" || change.Status == "removing" {
			selection[change.Location.Store] = true
		}
	}
	if len(selection) == 0 {
		return nil
	}
	path := s.trustPath(p.OldCA)
	receipt, ca, err := loadTrustReceipt(path, p.OldCA)
	if err != nil {
		return err
	}
	targets := managedTargets(ca, selection, true)
	r := publicTrustReport{Version: 1, SHA256: p.OldCA, Action: "restore", Stores: []publicTrustResult{}}
	report.Trust = &r
	for i := range p.Removals {
		change := &p.Removals[i]
		if change.Status != "removed" && change.Status != "removing" {
			continue
		}
		location := change.Location
		index := slices.IndexFunc(targets, func(t truststore.Target) bool { return t.PublicLocation() == location })
		if index == -1 {
			return fmt.Errorf("trust location %s %q is unavailable for compensation", location.Store, location.Path)
		}
		target := targets[index]
		result := registerPublicTrustTarget(target, &receipt, path, false)
		r.Stores = append(r.Stores, result)
		if result.State == "error" || result.Trusted == nil || !*result.Trusted {
			return fmt.Errorf("could not restore trust in %s %q: %s", location.Store, location.Path, result.Detail)
		}
		change.Status = "restored"
		if err := s.savePlan(p); err != nil {
			return err
		}
	}
	return nil
}
