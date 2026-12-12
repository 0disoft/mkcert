package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/managed/transition"
)

type stageRun struct {
	Observation *observationResult `json:"observation,omitempty"`
	Checks      []auditCheck       `json:"checks,omitempty"`
	ID          string             `json:"id"`
	Status      string             `json:"status"`
	Started     time.Time          `json:"started_at"`
	Duration    int64              `json:"duration_ms"`
	Reason      string             `json:"reason_code,omitempty"`
}

func (s managedStore) runStages(ctx context.Context, run composeCommand, state *managed.Authority, p *managedPlan, cfg managed.Project, ca *x509.Certificate, report *managedReport, apply func(managed.Destination) error) error {
	destinations := map[string]managed.Destination{}
	for _, dest := range cfg.Deployments {
		destinations[dest.ID] = dest
	}
	for i, stage := range cfg.Rollout.Stages {
		var last *stageRun
		for j := len(p.Stages) - 1; j >= 0; j-- {
			if p.Stages[j].ID == stage.ID {
				last = &p.Stages[j]
				break
			}
		}
		if last != nil {
			skip, err := transition.Checkpoint(stage.ID, last.Status, stage.Deployments, p.Rollout)
			if err != nil {
				return err
			}
			if skip {
				continue
			}
			switch last.Status {
			case "restoring":
				if err := s.restoreStage(ctx, run, p, stage, last, report); err != nil {
					return err
				}
			case "running":
				last.Status, last.Reason = "interrupted", "resume"
			}
		}
		p.Stages = append(p.Stages, stageRun{ID: stage.ID, Started: time.Now().UTC(), Status: "running"})
		attempt := &p.Stages[len(p.Stages)-1]
		report.TLS, report.Node, report.Host = nil, nil, nil
		if err := s.savePlan(p); err != nil {
			return err
		}
		recordChecks := func() {
			attempt.Checks = append(attempt.Checks, auditChecks(p.Project, report.TLS, report.Node, report.Host, nil)...)
		}
		verify := func(ids []string) error {
			for _, id := range ids {
				report.TLS, report.Node, report.Host = nil, nil, nil
				err := s.verifyStageDestination(ctx, run, p, cfg, ca, destinations[id], report)
				// Keep repeated samples bounded in the recovery journal.
				if attempt.Observation == nil {
					recordChecks()
				}
				if err != nil {
					return fmt.Errorf("verify %s: %w", id, err)
				}
			}
			return ctx.Err()
		}
		reason := "previous_unhealthy"
		var err error
		if stage.RequirePreviousHealthy {
			err = verify(cfg.Rollout.Stages[i-1].Deployments)
		}
		if err == nil {
			reason = "deployment_failed"
			for _, id := range stage.Deployments {
				report.TLS, report.Node, report.Host = nil, nil, nil
				err = apply(destinations[id])
				recordChecks()
				if err != nil {
					break
				}
			}
		}
		if err == nil && stage.Observation != nil {
			reason = "observation_failed"
			attempt.Observation = &observationResult{}
			err = observeStage(ctx, *stage.Observation, attempt.Observation, func() error { return verify(stage.Deployments) })
		}
		if err == nil && stage.Observe != "" {
			reason = "observation_failed"
			duration, _ := time.ParseDuration(stage.Observe)
			timer := time.NewTimer(duration)
			select {
			case <-ctx.Done():
				timer.Stop()
				err = ctx.Err()
			case <-timer.C:
				err = verify(stage.Deployments)
			}
		}
		attempt.Duration = time.Since(attempt.Started).Milliseconds()

		if err != nil {
			attempt.Reason = reason
			return s.stageFailure(ctx, run, state, p, stage, attempt, report, err)
		}
		attempt.Status = "verified"
		if err := s.savePlan(p); err != nil {
			return err
		}
	}
	return nil
}

func (s managedStore) verifyStageDestination(ctx context.Context, run composeCommand, p *managedPlan, cfg managed.Project, ca *x509.Certificate, dest managed.Destination, report *managedReport) error {
	var compose projectCompose
	var rendered managed.ComposeConfiguration
	if dest.Kind == "file" {
		out, err := rolloutOutput(p.Deployment, dest.ID)
		if err != nil {
			return err
		}
		if err := checkFileDirectory(out.Directory); err != nil {
			return err
		}
		var m managedFileManifest
		if err := readCAState(filepath.Join(out.Directory, managedFileManifestName), &m); err != nil {
			return err
		}
		generation, err := s.publishFileGeneration(out.Directory, fileView(p.Deployment, out), false)
		if err != nil {
			return err
		}
		if m.Version != 1 || m.Project != p.Project || m.Owner != s.fileOwner(p.Project) || m.Plan != p.ID || m.Phase != "staged" || !reflect.DeepEqual(m.Staged, generation) {
			return fmt.Errorf("staged file generation changed")
		}
	} else {
		var err error
		compose, rendered, err = p.checkedCompose(ctx, run)
		if err != nil {
			return err
		}
		if err := s.inspectCompose(ctx, run, *p.Deployment, p.Timeout); err != nil {
			return err
		}
	}
	return s.verifyManagedDeployment(ctx, compose, rendered, *p.Deployment, cfg.DestinationChecks(dest.ID), ca, p.Timeout, report)
}

func (s managedStore) stageFailure(ctx context.Context, run composeCommand, state *managed.Authority, p *managedPlan, stage managed.Stage, attempt *stageRun, report *managedReport, cause error) error {
	failure := fmt.Errorf("stage %q: %w", stage.ID, cause)
	p.Evidence, p.Quorums, p.ExternalApprovedAt = nil, nil, nil
	if p.Policy.OnFailure == "rollback_all" {
		attempt.Status = "failed"
		return errors.Join(failure, s.beginRollback(ctx, run, state, p, report))
	}
	p.Phase = "staged"
	attempt.Status = "restoring"
	if err := s.savePlan(p); err != nil {
		return errors.Join(failure, err)
	}
	return errors.Join(failure, s.restoreStage(ctx, run, p, stage, attempt, report))
}

func (s managedStore) restoreStage(ctx context.Context, run composeCommand, p *managedPlan, stage managed.Stage, attempt *stageRun, report *managedReport) error {
	for _, id := range slices.Backward(stage.Deployments) {
		switch p.Rollout[id] {
		case "pending", "restored":
			continue
		}
		if err := s.restoreDestination(ctx, run, p, id, report); err != nil {
			return err
		}
	}
	attempt.Status = "rolled_back"
	return s.savePlan(p)
}
