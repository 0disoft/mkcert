package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
)

// The operation journal identifies the exact plans owned by this rotation.
// Plan journals remain authoritative for reservations, proofs and recovery.
type managedRotationRun struct {
	Recovery   *rotationRecovery `json:"recovery,omitempty"`
	Version    int               `json:"schema_version"`
	ID         string            `json:"rotation_id"`
	CA         string            `json:"ca_id"`
	Phase      string            `json:"phase"`
	Old        string            `json:"old_ca_sha256"`
	Next       string            `json:"new_ca_sha256,omitempty"`
	Registry   uint64            `json:"registry_revision"`
	ECDSA      bool              `json:"ecdsa"`
	Timeout    time.Duration     `json:"timeout_ns"`
	Parallel   int               `json:"parallel"`
	Projects   []rotationStep    `json:"projects"`
	Confirmed  string            `json:"confirmed_rotation,omitempty"`
	Retirement string            `json:"retirement_plan,omitempty"`
}

type rotationStep struct {
	ID      string `json:"project_id"`
	Plan    string `json:"plan_id,omitempty"`
	Cleanup string `json:"cleanup_plan,omitempty"`
	Status  string `json:"status"`
}

func (s managedStore) rotationPath() string { return filepath.Join(s.dir, "rotation-run.json") }
func (s managedStore) checkpointRotation(j *managedRotationRun, phase string) error {
	j.Phase = phase
	return writeCAState(s.rotationPath(), j)
}

func (j *managedRotationRun) validate(a managed.Authority) error {
	if j.Version != 1 || j.CA != a.ID || !operationID.MatchString(j.ID) || !managedFingerprint(j.Old) || j.Timeout <= 0 || j.Parallel < 1 || j.Parallel > 4 || j.Next != "" && (!managedFingerprint(j.Next) || j.Next == j.Old) {
		return fmt.Errorf("invalid rotation journal")
	}
	switch j.Phase {
	case "preparing", "trust", "migrating", "awaiting_confirmation":
		if j.Confirmed != "" {
			return fmt.Errorf("invalid rotation confirmation")
		}
	case "single_trust", "retiring", "complete":
		if j.Confirmed != j.ID {
			return fmt.Errorf("missing retirement confirmation")
		}
	default:
		return fmt.Errorf("invalid rotation phase")
	}
	ids := a.ProjectIDs()
	if len(ids) == 0 || j.Registry != a.RegistryRevision || len(j.Projects) != len(ids) {
		return fmt.Errorf("project registry changed since rotation started")
	}
	for i, row := range j.Projects {
		if row.ID != ids[i] {
			return fmt.Errorf("rotation project set changed")
		}
		pending := a.LookupProject(row.ID).Pending
		if pending != "" && pending != row.Plan && pending != row.Cleanup {
			return fmt.Errorf("resolve unrelated project plan %s first", pending)
		}
	}
	if a.Pending != "" && a.Pending != j.Retirement {
		return fmt.Errorf("resolve unrelated authority plan %s first", a.Pending)
	}
	return nil
}

// Called under the exclusive authority lock. Never infer permission to change
// OS trust from registered projects, or to retire a root from a resume alone.
func (s managedStore) rotate(ctx context.Context, run composeCommand, a *managed.Authority, c managedCommand, r *managedReport) error {
	j, err := s.openRotation(ctx, *a, c, r)
	if err != nil {
		return err
	}
	r.Rotation = j
	// Derive the operator guidance from live state, never from the checkpoint.
	j.Recovery = nil
	defer func() { r.Phase = j.Phase; j.Recovery = j.recovery(*a, r.Plan) }()
	if c.confirmRetire != "" && (c.confirmRetire != j.ID || j.Phase != "awaiting_confirmation" && j.Confirmed != j.ID) {
		return fmt.Errorf("confirmation must match the rotation awaiting retirement")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.activateRotation(a, j); err != nil {
		return err
	}
	if a.Current != j.Next || a.Next != "" {
		return fmt.Errorf("saved rotation does not match active CA")
	}
	if j.Phase == "complete" {
		if a.Previous != "" || a.Last != j.Retirement {
			return fmt.Errorf("completed retirement no longer matches authority")
		}
		return nil
	}
	if a.Previous != j.Old && !(j.Phase == "retiring" && a.Previous == "" && a.Last == j.Retirement && j.Retirement != "") {
		return fmt.Errorf("previous CA changed during rotation")
	}
	if j.Phase == "migrating" {
		if err := s.rotateProjects(ctx, run, a, j, false, r); err != nil {
			return err
		}
		if err := s.validateMigrated(*a, false); err != nil {
			return err
		}
		if err := s.checkpointRotation(j, "awaiting_confirmation"); err != nil {
			return err
		}
	}
	if j.Phase == "awaiting_confirmation" {
		if c.confirmRetire == "" {
			return nil
		}
		if err := s.validateMigrated(*a, false); err != nil {
			return err
		}
		j.Confirmed = j.ID
		if err := s.checkpointRotation(j, "single_trust"); err != nil {
			return err
		}
	}
	return s.retireRotationPlan(ctx, run, a, j, r)
}

func (s managedStore) openRotation(ctx context.Context, a managed.Authority, c managedCommand, r *managedReport) (*managedRotationRun, error) {
	var j managedRotationRun
	if c.apply {
		if a.Previous != "" || a.Next != "" {
			return nil, fmt.Errorf("rotation already in progress; use rotate --resume or finish the manual rotation")
		}
		if err := s.inspectRotation(ctx, a, r); err != nil {
			return nil, err
		}
		j = managedRotationRun{Version: 1, CA: a.ID, ID: newOperationID(), Old: a.Current, Registry: a.RegistryRevision, ECDSA: c.ecdsa, Timeout: c.timeout, Parallel: c.parallel}
		for _, id := range a.ProjectIDs() {
			j.Projects = append(j.Projects, rotationStep{ID: id, Status: "pending"})
		}
		if err := s.checkpointRotation(&j, "preparing"); err != nil {
			return nil, err
		}
	} else {
		if err := readCAState(s.rotationPath(), &j); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("no saved rotation; start with rotate --apply")
			}
			return nil, err
		}
	}
	if err := j.validate(a); err != nil {
		return nil, err
	}
	return &j, nil
}

func (s managedStore) activateRotation(a *managed.Authority, j *managedRotationRun) error {
	if j.Phase == "preparing" {
		if a.Current != j.Old || a.Previous != "" {
			return fmt.Errorf("authority changed before preparation")
		}
		if a.Next == "" {
			if err := s.prepareCA(a, j.ECDSA); err != nil {
				return err
			}
		}
		j.Next = a.Next
		if err := s.checkpointRotation(j, "trust"); err != nil {
			return err
		}
	}
	if j.Phase == "trust" {
		if a.Current == j.Old && a.Next == j.Next && a.Next != "" {
			if err := s.activateCA(a); err != nil {
				return fmt.Errorf("verify the next CA in the recorded stores before rotate --resume: %w", err)
			}
		}
		if a.Current != j.Next || a.Previous != j.Old {
			return fmt.Errorf("CA rotation was changed or rolled back")
		}
		if err := s.checkpointRotation(j, "migrating"); err != nil {
			return err
		}
	}
	return nil
}

func (s managedStore) retireRotationPlan(ctx context.Context, run composeCommand, a *managed.Authority, j *managedRotationRun, r *managedReport) error {
	if j.Phase == "single_trust" {
		if err := s.rotateProjects(ctx, run, a, j, true, r); err != nil {
			return err
		}
		if err := s.validateMigrated(*a, true); err != nil {
			return err
		}
		var planned managedReport
		if err := s.plan(ctx, run, *a, "retire", "", j.Timeout, j.Parallel, false, &planned); err != nil {
			return err
		}
		j.Retirement = planned.PlanID
		if err := s.checkpointRotation(j, "retiring"); err != nil {
			return err
		}
	}
	p, err := s.loadPlan(j.Retirement)
	if err != nil {
		return err
	}
	if p.Kind != "retire" || p.Current != j.Next || p.OldCA != j.Old {
		return fmt.Errorf("retirement does not match rotation")
	}
	r.PlanID, r.Plan = p.ID, &p
	if p.Phase == "planned" || p.Phase == "removing" {
		if err := s.validateMigrated(*a, true); err != nil {
			return err
		}
		scopes, err := p.externalEvidenceScopes(*a)
		if err != nil {
			return err
		}
		if err := s.requireExternalProofs(*a, p, scopes); err != nil {
			return fmt.Errorf("%w: %w", errManagedExternalVerificationRequired, err)
		}
	}
	if err := s.runPlan(ctx, run, a, p.ID, "apply", "", r); err != nil {
		return err
	}
	if a.Previous != "" || a.Last != p.ID {
		return fmt.Errorf("retirement was rolled back")
	}
	return s.checkpointRotation(j, "complete")
}

func (s managedStore) validateMigrated(a managed.Authority, single bool) error {
	ca, err := s.deploymentCA(a.Current)
	if err != nil {
		return err
	}
	for _, id := range a.ProjectIDs() {
		slot := a.LookupProject(id)
		input, err := s.registeredProject(a, id)
		if err != nil {
			return err
		}
		d := slot.Deployment
		if d == nil || slot.Pending != "" || d.Issuer != a.Current || d.ProjectDigest != input.digest {
			return fmt.Errorf("project %q has not migrated", id)
		}
		if single && len(input.config.MTLSCertificates()) > 0 && !slices.Equal(d.TrustRoots, []string{a.Current}) {
			return fmt.Errorf("project %q still has overlapping trust", id)
		}
		if err := s.verifyArtifact(*d, input.config, ca); err != nil {
			return err
		}
		for _, out := range d.FileOutputs() {
			if err := s.inspectPublishedFile(id, out, d); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s managedStore) rotateProjects(ctx context.Context, run composeCommand, a *managed.Authority, j *managedRotationRun, cleanup bool, r *managedReport) error {
	for i := range j.Projects {
		if err := ctx.Err(); err != nil {
			return err
		}
		row := &j.Projects[i]
		slot := a.LookupProject(row.ID)
		id := &row.Plan
		if cleanup {
			id = &row.Cleanup
			if slot.Deployment == nil || slot.Deployment.Issuer != j.Next {
				return fmt.Errorf("project %q is no longer migrated", row.ID)
			}
			if *id == "" && len(slot.Deployment.TrustRoots) < 2 {
				row.Status = "verified"
				continue
			}
		}
		// A full policy rollback closes that plan. Only a subsequent explicit
		// resume may create a replacement against the restored generation.
		if *id != "" && slot.Pending == "" && slot.Last == *id {
			prior, err := s.loadPlan(*id)
			if err != nil {
				return err
			}
			if prior.Phase == "rolled_back" && prior.Project == row.ID && prior.Current == j.Next && prior.SingleTrust == cleanup {
				*id = ""
			}
		}
		if *id == "" {
			if !cleanup && slot.Deployment != nil && slot.Deployment.Issuer == j.Next {
				row.Status = "migrated"
				continue
			}
			var planned managedReport
			if err := s.plan(ctx, run, *a, "deploy", row.ID, j.Timeout, j.Parallel, false, &planned); err != nil {
				return fmt.Errorf("plan project %q: %w", row.ID, err)
			}
			if cleanup {
				planned.Plan.SingleTrust = true
				if err := s.savePlan(planned.Plan); err != nil {
					return err
				}
			}
			*id = planned.PlanID
			row.Status = "planned"
			if err := s.checkpointRotation(j, j.Phase); err != nil {
				return err
			}
		}
		if slot.Last == *id && slot.Pending == "" && slot.Deployment != nil && slot.Deployment.Issuer == j.Next && (row.Status == "migrated" && !cleanup || row.Status == "verified" && cleanup) {
			continue
		}
		p, err := s.loadPlan(*id)
		if err != nil {
			return err
		}
		if p.Kind != "deploy" || p.Project != row.ID || p.Current != j.Next || p.OldCA != j.Old || p.SingleTrust != cleanup {
			return fmt.Errorf("plan %s does not match rotation", p.ID)
		}
		action := "apply"
		if slot.Pending == p.ID {
			action = "resume"
		}
		result := managedReport{}
		err = s.runPlan(ctx, run, a, p.ID, action, "", &result)
		if err != nil || a.LookupProject(row.ID).Last != p.ID || result.Phase != "complete" {
			r.Plan, r.PlanID, r.Project, r.executionResult = result.Plan, p.ID, row.ID, result.executionResult
			row.Status = result.Phase
			if err == nil {
				err = fmt.Errorf("plan %s did not complete; inspect before retrying", p.ID)
			}
			return errors.Join(err, s.checkpointRotation(j, j.Phase))
		}
		row.Status = "migrated"
		if cleanup {
			row.Status = "verified"
		}
		if err := s.checkpointRotation(j, j.Phase); err != nil {
			return err
		}
	}
	return nil
}

type rotationRecovery struct {
	Next          string   `json:"next_action"`
	CanRollbackCA bool     `json:"can_rollback_ca"`
	Plans         []string `json:"review_plans,omitempty"`
}

func (j managedRotationRun) recovery(a managed.Authority, p *managedPlan) *rotationRecovery {
	if j.Phase == "complete" {
		return nil
	}
	recovery := &rotationRecovery{Next: "resume", CanRollbackCA: (a.Next != "" || a.Previous != "") && a.PendingFor("") == ""}
	if a.Pending != "" {
		recovery.Plans = append(recovery.Plans, a.Pending)
	}
	for _, row := range j.Projects {
		slot := a.LookupProject(row.ID)
		if slot.Pending != "" {
			recovery.Plans = append(recovery.Plans, slot.Pending)
		}
		if slot.Deployment != nil && slot.Deployment.Issuer != j.Old {
			recovery.CanRollbackCA = false
			for _, id := range []string{row.Cleanup, row.Plan} {
				if id != "" && id != slot.Pending {
					recovery.Plans = append(recovery.Plans, id)
				}
			}
		}
	}
	switch {
	case j.Phase == "trust":
		recovery.Next = "verify_next_trust"
	case j.Phase == "awaiting_confirmation":
		recovery.Next = "confirm_retirement"
	case p != nil && (p.Phase == managedAwaitingExternal || p.Kind == "retire" && p.Phase == "planned"):
		recovery.Next = "check_external_proofs"
	}
	return recovery
}
