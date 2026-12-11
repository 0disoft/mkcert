package main

import (
	"context"
	"fmt"
	"time"
)

type managedRenewalReport struct {
	Mode         string                      `json:"mode"`
	Status       string                      `json:"status"`
	RotationCA   string                      `json:"rotation_ca_sha256,omitempty"`
	Certificates []managedRenewalCertificate `json:"certificates,omitempty"`
}

type managedRenewalCertificate struct {
	ID                 string     `json:"id"`
	Action             string     `json:"action"`
	Reason             string     `json:"reason_code"`
	NotAfter           time.Time  `json:"not_after"`
	CurrentNotAfter    *time.Time `json:"current_not_after,omitempty"`
	RenewalWindowStart *time.Time `json:"renewal_window_start,omitempty"`
}

func (c managedCommand) beginRenewalReport(state managedAuthority, report *managedReport) error {
	renewal := &managedRenewalReport{Mode: "check", Status: "failed"}
	if c.apply {
		renewal.Mode = "apply"
	}
	report.Renewal = renewal
	if c.project != "" {
		report.Project = c.project
	}
	if state.Pending != "" {
		report.PlanID, report.Phase, report.Reason = state.Pending, "blocked", "pending_plan"
		renewal.Status = "blocked"
		return fmt.Errorf("resolve pending plan %s with managed resume or rollback", state.Pending)
	}
	if state.Next != "" || state.Previous != "" {
		renewal.Status, renewal.RotationCA = "blocked", state.Next
		if renewal.RotationCA == "" {
			renewal.RotationCA = state.Current
		}
		report.Phase, report.Reason = "blocked", "ca_rotation_in_progress"
		return fmt.Errorf("finish or roll back CA rotation %s before renewing certificates", renewal.RotationCA)
	}
	return nil
}

func (s managedStore) renew(ctx context.Context, run composeCommand, state *managedAuthority, c managedCommand, report *managedReport) error {
	if err := c.beginRenewalReport(*state, report); err != nil {
		return err
	}
	renewal := report.Renewal
	project, err := selectManagedDeploymentProject(state.projectIDs(), c.project)
	if err != nil {
		return err
	}
	report.Project = project
	input, err := s.registeredProject(*state, project)
	if err != nil {
		return err
	}
	previous := state.project(project).Deployment
	if err := s.checkManagedFileTarget(input.fileDir, previous); err != nil {
		return err
	}
	ca, err := s.deploymentCA(state.Current)
	if err != nil {
		return err
	}
	assessment := &managedPlan{Current: state.Current, Previous: previous}
	decisions, err := s.prepareManagedIssuance(assessment, input.config, ca, time.Now())
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	needed := false
	for _, decision := range decisions {
		item := describeManagedRenewal(decision)
		renewal.Certificates = append(renewal.Certificates, item)
		needed = needed || item.Action != "reuse"
	}
	if !needed {
		renewal.Status = "up_to_date"
		return nil
	}
	renewal.Status = "renewal_needed"
	if !c.apply {
		report.Phase, report.Reason = "complete", "renewal_needed"
		return errProjectNeedsIssuance
	}
	if err := s.plan(ctx, run, *state, "deploy", project, c.timeout, c.parallel, false, report); err != nil {
		return err
	}
	if err := s.runPlan(ctx, run, state, report.PlanID, "apply", report); err != nil {
		return err
	}
	renewal.Status = "applied"
	return nil
}

func describeManagedRenewal(decision managedIssuanceDecision) managedRenewalCertificate {
	item := managedRenewalCertificate{
		ID: decision.spec.ID, Action: "renew", Reason: decision.reason, NotAfter: decision.certificate.NotAfter,
	}
	switch decision.reason {
	case "valid_pair":
		item.Action = "reuse"
	case "missing_pair":
		item.Action = "create"
	}
	if leaf := decision.priorLeaf; leaf != nil {
		item.CurrentNotAfter = &leaf.NotAfter
		if leaf.NotBefore.Before(leaf.NotAfter) {
			start := renewalWindowStart(leaf)
			item.RenewalWindowStart = &start
		}
	}
	return item
}
