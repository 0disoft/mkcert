package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

type managedRenewalReport struct {
	Independent  bool                        `json:"independent,omitempty"`
	Mode         string                      `json:"mode"`
	Status       string                      `json:"status"`
	RotationCA   string                      `json:"rotation_ca_sha256,omitempty"`
	Certificates []managedRenewalCertificate `json:"certificates,omitempty"`
	Projects     []managedRenewalProject     `json:"projects,omitempty"`
}

type managedRenewalProject struct {
	Approval     *batchApproval              `json:"approval,omitempty"`
	Project      string                      `json:"project_id"`
	Status       string                      `json:"status"`
	PlanID       string                      `json:"plan_id,omitempty"`
	Phase        string                      `json:"phase,omitempty"`
	Detail       string                      `json:"detail,omitempty"`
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

func (s managedStore) beginRenewalReport(c managedCommand, state managed.Authority, report *managedReport) error {
	renewal := &managedRenewalReport{Mode: "check", Status: "failed"}
	if c.apply {
		renewal.Mode = "apply"
	}
	report.Renewal = renewal
	if c.independent {
		if state.Version != 3 {
			return fmt.Errorf("--independent requires v3 state")
		}
		renewal.Independent = true
		if c.resumeReady {
			renewal.Mode = "resume_ready"
		}
	}
	if c.allProjects {
		report.Project = ""
		for _, project := range state.ProjectIDs() {
			renewal.Projects = append(renewal.Projects, managedRenewalProject{Project: project, Status: "not_run"})
		}
	} else if c.project != "" {
		report.Project = c.project
	}
	pending := state.Pending
	if pending == "" && !c.independent {
		pending = state.PendingFor(c.project)
	}
	if pending != "" {
		report.PlanID, report.Phase, report.Reason = pending, "blocked", "pending_plan"
		renewal.Status = "blocked"
		if c.allProjects {
			if pending, err := s.loadPlan(pending); err == nil {
				report.Project = pending.Project
				waiting := pending.Phase == managedAwaitingExternal
				for i := range renewal.Projects {
					row := &renewal.Projects[i]
					if row.Project == pending.Project {
						row.PlanID, row.Phase, row.Status = pending.ID, pending.Phase, "blocked"
						if waiting {
							row.Status = managedAwaitingExternal
						}
						break
					}
				}
				if waiting {
					report.Phase, renewal.Status = managedAwaitingExternal, managedAwaitingExternal
					return fmt.Errorf("%w; resolve pending plan %s with managed resume or rollback",
						errManagedExternalVerificationRequired, pending.ID)
				}
			}
		}
		return fmt.Errorf("resolve pending plan %s with managed resume or rollback", pending)
	}
	if c.rotation {
		if state.Previous == "" || state.Next != "" {
			return fmt.Errorf("--rotation requires an activated CA with a previous issuer")
		}
		renewal.RotationCA = state.Current
		return nil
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

func (s managedStore) renew(ctx context.Context, run composeCommand, state *managed.Authority, c managedCommand, report *managedReport) error {
	if err := s.beginRenewalReport(c, *state, report); err != nil {
		return err
	}
	if c.independent {
		return s.renewIndependent(ctx, run, state, c, report)
	}
	if c.allProjects {
		return s.renewProjects(ctx, run, state, c, report)
	}
	project, err := selectManagedDeploymentProject(state.ProjectIDs(), c.project)
	if err != nil {
		return err
	}
	return s.renewProject(ctx, run, state, c, project, report)
}

func (s managedStore) renewProjects(ctx context.Context, run composeCommand, state *managed.Authority, c managedCommand, report *managedReport) error {
	renewal := report.Renewal
	if len(renewal.Projects) == 0 {
		return fmt.Errorf("register a managed project first")
	}
	results := make([]error, len(renewal.Projects))
	runProject := func(i int) {
		row := &renewal.Projects[i]
		item := managedReport{Phase: "failed", Renewal: &managedRenewalReport{Status: "failed"}}
		err := s.renewProject(ctx, run, state, c, row.Project, &item)
		row.Status, row.PlanID, row.Phase = item.Renewal.Status, item.PlanID, item.Phase
		row.Certificates = item.Renewal.Certificates
		if err == nil || errors.Is(err, errProjectNeedsIssuance) {
			row.Phase = "complete"
		} else {
			row.Status, row.Detail = "failed", err.Error()
			if errors.Is(err, errManagedExternalVerificationRequired) {
				row.Status = managedAwaitingExternal
			}
		}
		results[i] = err
		if c.apply && (item.PlanID != "" || err != nil) {
			report.Project, report.PlanID, report.Plan, report.Phase = row.Project, item.PlanID, item.Plan, row.Phase
		}
	}
	if c.apply {
		for i := range renewal.Projects {
			if err := ctx.Err(); err != nil {
				report.Phase = "failed"
				return err
			}
			runProject(i)
			if err := results[i]; err != nil {
				renewal.Status = renewal.Projects[i].Status
				return fmt.Errorf("project %q: %w", renewal.Projects[i].Project, err)
			}
		}
	} else {
		managed.ParallelJobs(ctx, len(renewal.Projects), c.parallel, runProject)
		var failures []error
		needed := false
		for i, err := range results {
			switch {
			case errors.Is(err, errProjectNeedsIssuance):
				needed = true
			case err != nil:
				failures = append(failures, fmt.Errorf("project %q: %w", renewal.Projects[i].Project, err))
			}
		}
		if err := errors.Join(append(failures, ctx.Err())...); err != nil {
			return err
		}
		if needed {
			report.Phase, report.Reason = "complete", "renewal_needed"
			renewal.Status = "renewal_needed"
			return errProjectNeedsIssuance
		}
	}
	renewal.Status = "complete"
	return nil
}

func (s managedStore) renewProject(ctx context.Context, run composeCommand, state *managed.Authority, c managedCommand, project string, report *managedReport) error {
	renewal := report.Renewal
	report.Project = project
	input, err := s.registeredProject(*state, project)
	if err != nil {
		return err
	}
	previous := state.LookupProject(project).Deployment
	if err := s.checkOutputs(input, previous); err != nil {
		return err
	}
	ca, err := s.deploymentCA(state.Current)
	if err != nil {
		return err
	}
	if c.rotation && previous != nil && previous.Issuer == state.Current {
		if previous.ProjectDigest != input.digest {
			return fmt.Errorf("deploy the changed project configuration before retirement")
		}
		if err := s.verifyArtifact(*previous, input.config, ca); err != nil {
			return err
		}
		renewal.Status = "up_to_date"
		return nil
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
	if err := s.plan(ctx, run, *state, "deploy", project, c.timeout, c.parallel, c.requireExternalTLS, report); err != nil {
		return err
	}
	if err := s.runPlan(ctx, run, state, report.PlanID, "apply", "", report); err != nil {
		if errors.Is(err, errManagedExternalVerificationRequired) {
			renewal.Status = managedAwaitingExternal
		}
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
			start := certificate.RenewalWindowStart(leaf)
			item.RenewalWindowStart = &start
		}
	}
	return item
}
