package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"filippo.io/mkcert/internal/managed"
)

// The shared authority lock keeps the registry and CA stable. Each worker
// reads its slot after taking the same lock as a standalone deployment.
func (s managedStore) renewIndependent(ctx context.Context, run composeCommand, state *managed.Authority, c managedCommand, report *managedReport) error {
	renewal := report.Renewal
	rows := renewal.Projects
	if len(rows) == 0 {
		return fmt.Errorf("register a managed project first")
	}
	s.batch = newResourceIndex(*state)
	results := make([]error, len(rows))
	workers := min(c.parallel, len(rows))
	// Split the concurrency budget between projects and new Compose plans.
	c.parallel /= workers
	managed.ParallelJobs(ctx, len(rows), workers, func(i int) {
		row := &rows[i]
		pending := state.LookupProject(row.Project).Pending
		err := s.renewIndependentProject(ctx, run, c, row, pending)
		results[i] = err
		switch {
		case err == nil || errors.Is(err, errProjectNeedsIssuance):
			row.Phase = "complete"
		case errors.Is(err, errManagedExternalVerificationRequired):
			row.Status = managedAwaitingExternal
			row.Detail = err.Error()
		default:
			row.Status = "failed"
			if row.Phase == "" {
				row.Phase = "failed"
			}
			row.Detail = err.Error()
		}
	})
	latest, loadErr := s.load()
	if loadErr == nil {
		*state = latest
	} else {
		report.State = nil
	}
	failures := []error{ctx.Err(), loadErr}
	var waiting, needed bool
	for i, err := range results {
		switch {
		case errors.Is(err, errManagedExternalVerificationRequired):
			waiting = true
		case errors.Is(err, errProjectNeedsIssuance):
			needed = true
		case err != nil:
			failures = append(failures, fmt.Errorf("project %q: %w", rows[i].Project, err))
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if waiting {
		report.Phase, renewal.Status = managedAwaitingExternal, managedAwaitingExternal
		return errManagedExternalVerificationRequired
	}
	if needed {
		report.Phase, report.Reason, renewal.Status = "complete", "renewal_needed", "renewal_needed"
		return errProjectNeedsIssuance
	}
	renewal.Status = "complete"
	return nil
}

func (s managedStore) renewIndependentProject(ctx context.Context, run composeCommand, c managedCommand, row *managedRenewalProject, initialPending string) error {
	if c.resumeReady && initialPending == "" {
		row.Status = "skipped"
		return nil
	}
	release, err := s.lockProject(ctx, row.Project)
	if err != nil {
		return err
	}
	defer release()
	current, err := s.loadProjects(row.Project)
	if err != nil {
		return err
	}
	return s.renewLockedProject(ctx, run, c, row, initialPending, &current)
}

// Caller holds the project lock from snapshot selection through publication.
func (s managedStore) renewLockedProject(ctx context.Context, run composeCommand, c managedCommand, row *managedRenewalProject, initialPending string, current *managed.Authority) error {
	slot := current.LookupProject(row.Project)
	if slot.Pending != "" {
		row.PlanID = slot.Pending
		p, err := s.loadPlan(slot.Pending)
		if err != nil {
			return err
		}
		row.Phase = p.Phase
		if p.Project != row.Project || p.Kind != "deploy" || p.Phase != managedAwaitingExternal || !p.requiresDeploymentEvidence() || !p.currentFor(*current) {
			return fmt.Errorf("resolve pending plan %s with managed resume or rollback", p.ID)
		}
		input, err := s.checkedPlanProject(*current, p)
		if err != nil {
			return err
		}
		approval, err := deploymentApproval(p, input.config, current.ID, time.Now().UTC())
		row.Approval = &approval
		if err != nil {
			if len(approval.Outstanding) == 0 {
				return err
			}
			return fmt.Errorf("%w: %w", errManagedExternalVerificationRequired, err)
		}
		if !c.resumeReady {
			return fmt.Errorf("%w: proofs ready for resume", errManagedExternalVerificationRequired)
		}
		if initialPending != p.ID {
			return fmt.Errorf("pending plan changed during batch")
		}
		var item managedReport
		err = s.runPlan(ctx, run, current, p.ID, "resume", "", &item)
		row.executionResult = item.executionResult
		row.Phase = item.Phase
		if err == nil {
			row.Status = "resumed"
			row.Approval = nil
		} else if errors.Is(err, errManagedExternalVerificationRequired) {
			row.Approval = nil
		}
		return err
	}
	if c.resumeReady {
		row.Status = "skipped"
		return nil
	}
	item := managedReport{Phase: "failed", Renewal: &managedRenewalReport{Status: "failed"}}
	err := s.renewProject(ctx, run, current, c, row.Project, &item)
	row.Status, row.PlanID, row.Phase = item.Renewal.Status, item.PlanID, item.Phase
	row.executionResult = item.executionResult
	row.Certificates = item.Renewal.Certificates
	if errors.Is(err, errManagedExternalVerificationRequired) && item.Plan != nil {
		input, checkErr := s.checkedPlanProject(*current, *item.Plan)
		if checkErr != nil {
			return checkErr
		}
		approval, _ := deploymentApproval(*item.Plan, input.config, current.ID, time.Now().UTC())
		row.Approval = &approval
	}
	return err
}
