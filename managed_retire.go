package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
)

func (s managedStore) applyRetirementPlan(ctx context.Context, run composeCommand, state *managedAuthority, p *managedPlan, input managedProjectInput, report *managedReport) error {
	if err := s.verifyNextTrust(p.Current, appendUniqueLocations(slices.Clone(state.Location[p.OldCA]), state.Location[p.Current])); err != nil {
		return err
	}
	ca, err := s.certificate(p.Current, true)
	if err != nil {
		return err
	}
	active := *state.Deployment
	if err := s.verifyArtifact(active, input.config, ca); err != nil {
		return err
	}
	compose, config, err := p.checkedCompose(ctx, run)
	if err != nil {
		return err
	}
	if err := s.verifyManagedDeployment(ctx, compose, config, active, input.config, ca, p.Timeout, report); err != nil {
		return err
	}
	current, err := s.registeredProject(*state)
	if err != nil {
		return err
	}
	if current.digest != p.Digest || current.composeFile != p.ComposeFile {
		return fmt.Errorf("project changed during retirement verification")
	}
	if _, _, err := p.checkedCompose(ctx, run); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.removeManagedTrust(p, report)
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
	selection := make(trustSelection)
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
				p.Removals = append(p.Removals, managedTrustChange{Location: row.trustLocation, Status: "pending"})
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
		index := slices.IndexFunc(targets, func(t trustTarget) bool { return t.publicLocation() == location })
		if index == -1 || !receipt.owns(location) {
			return fmt.Errorf("recorded trust location %s %q is unavailable", location.Store, location.Path)
		}
		target := targets[index]
		result := target.apply(checkTrust, true)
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
	var selection = make(trustSelection)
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
		index := slices.IndexFunc(targets, func(t trustTarget) bool { return t.publicLocation() == location })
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
