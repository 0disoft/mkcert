package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/managed/transition"
)

type recoveryPreview struct {
	ArtifactStatus      string          `json:"artifact_status"`
	StageRollback       []string        `json:"stage_rollback,omitempty"`
	Operation           string          `json:"operation"`
	Scope               string          `json:"scope"`
	NextStage           string          `json:"next_stage,omitempty"`
	InvalidatesEvidence bool            `json:"invalidates_evidence"`
	Previous            *deploymentView `json:"previous,omitempty"`
	Candidate           *deploymentView `json:"candidate,omitempty"`
	Approval            *batchApproval  `json:"approval,omitempty"`
	Blockers            []string        `json:"blockers,omitempty"`
}

func (s managedStore) recoveryArtifact(d *managed.Deployment) error {
	cfg, err := s.deploymentManifest(*d)
	if err != nil {
		return err
	}
	ca, err := s.certificate(d.Issuer, false)
	if err != nil {
		return err
	}
	if d.ComposeFile != "" {
		if info, err := os.Lstat(filepath.Join(s.artifact(d.Artifact), "compose.json")); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("Compose override unavailable")
		}
	}
	return s.verifyArtifact(*d, cfg, ca)
}

func (p managedPlan) nextStage() string {
	if p.Policy == nil {
		return ""
	}
	for _, stage := range p.Policy.Stages {
		i := slices.IndexFunc(p.Stages, func(run stageRun) bool { return run.ID == stage.ID && run.Status == "verified" })
		if i < 0 {
			return stage.ID
		}
	}
	return ""
}

// Read only journal state and immutable artifacts. Never reserve a project,
// run Compose, refresh a proof or write an execution record for a preview.
func (s managedStore) recoveryDiff(a managed.Authority, c managedCommand, r *managedReport) error {
	p, err := s.loadPlan(c.planID)
	if err != nil {
		return err
	}
	if p.Kind != "deploy" {
		return fmt.Errorf("recovery previews require a deployment plan")
	}
	decision, err := p.recoveryDecision(a, c.operation, c.deployment)
	if err != nil {
		return err
	}
	step, err := decision.Next()
	if err != nil {
		return err
	}
	if step == transition.Finalize {
		decision.Phase, err = transition.Terminal(p.Phase)
		if err != nil {
			return err
		}
		step, err = decision.Next()
		if err != nil {
			return err
		}
	}
	if step == transition.Rollout && (!decision.Current || p.OldCA != a.Previous) {
		return fmt.Errorf("rollout is stale")
	}
	undo := step == transition.Rollback || step == transition.Rollout && c.operation == "rollback"
	old := p.rollbackDeployment()
	rec := &recoveryPreview{ArtifactStatus: "not_required", Operation: c.operation, Scope: "plan", Previous: viewDeployment(old), Candidate: viewDeployment(p.Deployment)}
	if undo {
		rec.Operation = "rollback"
	}
	if c.deployment != "" {
		rec.Scope = "deployment"
		if undo {
			change, err := transition.DestinationRollback(c.deployment, p.Rollout[c.deployment], decision.Reserved)
			if err != nil {
				return err
			}
			if !change {
				step = transition.Done
			}
		}
	}
	d := &deploymentDiff{Recovery: rec, Rollout: p.Policy, Approval: p.Approval, Required: p.requiresDeploymentEvidence(), Certificates: []managedRenewalCertificate{}, Deployments: []destinationChange{}}
	r.Project, r.PlanID, r.Phase, r.Diff = p.Project, p.ID, p.Phase, d
	restoringGroup := false
	if step == transition.Apply && p.Phase == "staged" && p.Grouped {
		for _, group := range p.Groups {
			if group.Phase == "restoring" {
				rec.Blockers = append(rec.Blockers, "finish rollback --group "+group.ID)
				restoringGroup = true
			}
		}
	}
	if step == transition.Apply || step == transition.Rollout && !undo {
		rec.NextStage = p.nextStage()
		input, err := s.checkedPlanProject(a, p)
		if err != nil {
			rec.Blockers = append(rec.Blockers, err.Error())
		} else if p.Phase == managedAwaitingExternal {
			approval, err := deploymentApproval(p, input.config, a.ID, time.Now().UTC())
			rec.Approval = &approval
			if err != nil {
				rec.Blockers = append(rec.Blockers, err.Error())
			}
		}
		if p.Policy == nil {
			for id, phase := range p.Rollout {
				if phase == "restoring" {
					rec.Blockers = append(rec.Blockers, "finish rollback --deployment "+id)
				}
			}
		}
	}
	var destinations []destinationChange
	for _, out := range p.Outputs {
		destinations = append(destinations, destinationChange{ID: out.ID, Kind: "file"})
	}
	if p.ComposeFile != "" {
		id := "default"
		if p.Deployment != nil && p.Deployment.ComposeID != "" {
			id = p.Deployment.ComposeID
		} else if input, err := s.registeredProject(a, p.Project); err == nil && input.composeID != "" {
			id = input.composeID
		}
		destinations = append(destinations, destinationChange{ID: id, Kind: "compose"})
	} else if step == transition.Rollback && p.Phase != "reverted" && p.Rollout == nil && p.Deployment != nil && old != nil && old.ComposeFile != "" {
		// A full rollback also restarts the previous Compose services after detach.
		id := old.ComposeID
		if id == "" {
			id = "default"
		}
		destinations = append(destinations, destinationChange{ID: id, Kind: "compose"})
	}
	if p.Policy != nil {
		// Compare full rollback with the policy's automatic stage compensation.
		var order []string
		stageID := p.nextStage()
		if stageID == "" && len(p.Stages) > 0 {
			stageID = p.Stages[len(p.Stages)-1].ID
		}
		for _, stage := range p.Policy.Stages {
			order = append(order, stage.Deployments...)
			if stage.ID == stageID && p.Policy.OnFailure == "rollback_stage" && step != transition.Done {
				for _, id := range slices.Backward(stage.Deployments) {
					if phase := p.Rollout[id]; phase != "" && phase != "pending" && phase != "restored" {
						rec.StageRollback = append(rec.StageRollback, id)
					}
				}
			}
		}
		if undo {
			slices.Reverse(order)
		}
		slices.SortStableFunc(destinations, func(x, y destinationChange) int { return slices.Index(order, x.ID) - slices.Index(order, y.ID) })
	}
	needsPrevious, restoreCompose := false, false
	for _, row := range destinations {
		if c.deployment != "" && c.deployment != row.ID {
			continue
		}
		phase := p.Rollout[row.ID]
		row.Phase = phase
		if phase == "" {
			row.Phase = p.Phase
		}
		row.Action = "unchanged"
		switch {
		case step == transition.Done:
		case step == transition.Commit || p.Phase == "reverted":
			if row.Kind == "file" && (p.Phase != "reverted" || p.Rollout == nil) {
				row.Action = "finalize"
			}
		case step == transition.Rollback && p.Rollout != nil && p.Overlap != nil && row.Kind == "compose":
			// restoreRollout switches Compose back to the original trust bundle
			// even when the leaf stage is still pending or already restored.
			row.Action = "restore_previous"
			needsPrevious, restoreCompose = true, true
		case undo:
			if p.Deployment == nil || phase == "pending" || phase == "restored" {
				break
			}
			restore := old != nil && old.ComposeFile != ""
			if row.Kind == "file" {
				out, _ := rolloutOutput(p.Deployment, row.ID)
				if p.Deployment.FileDirectory != "" {
					out.Directory = p.Deployment.FileDirectory
				}
				restore = fileView(old, out) != nil
				row.Action = "deactivate"
			} else {
				row.Action = "restore_base"
			}
			if restore {
				row.Action = "restore_previous"
				needsPrevious = true
				restoreCompose = restoreCompose || row.Kind == "compose"
			}
		case step == transition.Rollout && decision.Targeted && phase == "verified":
			// A repeated target is skipped. Only the final project-wide
			// checks can still verify it once all destinations are ready.
			row.Action = "verify"
			for _, other := range p.Rollout {
				if other != "verified" {
					row.Action = "unchanged"
					break
				}
			}
		case p.Phase == managedAwaitingExternal || phase == "verified":
			row.Action = "verify"
		case phase == "restoring" || row.Kind == "compose" && restoringGroup:
			row.Action = "finish_restore"
		default:
			row.Action = "apply"
		}
		if row.Action != "unchanged" {
			d.Affected++
		}
		d.Deployments = append(d.Deployments, row)
	}
	if c.deployment != "" && len(d.Deployments) == 0 {
		return fmt.Errorf("unknown deployment %q", c.deployment)
	}
	rec.InvalidatesEvidence = undo && step != transition.Done && len(p.Evidence) > 0
	if needsPrevious {
		rec.ArtifactStatus = "available"
		previous := *old
		if p.Rollout != nil && !restoreCompose {
			// Match restoreDestination's file-only scope.
			previous.ComposeFile = ""
		}
		if err := s.recoveryArtifact(&previous); err != nil {
			rec.ArtifactStatus = "unavailable"
			rec.Blockers = append(rec.Blockers, "previous artifact: "+err.Error())
		}
	}
	if !undo && step != transition.Done && p.Deployment != nil {
		rec.ArtifactStatus = "available"
		candidate := *p.Deployment
		if step == transition.Rollout && p.Policy == nil {
			// Manual rollouts skip verified destinations and unselected targets.
			if p.Rollout[candidate.ComposeID] == "verified" || decision.Targeted && c.deployment != candidate.ComposeID {
				candidate.ComposeFile = ""
			}
		}
		if err := s.recoveryArtifact(&candidate); err != nil {
			rec.ArtifactStatus = "unavailable"
			rec.Blockers = append(rec.Blockers, "candidate artifact: "+err.Error())
		}
	}
	return nil
}
