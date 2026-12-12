package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/truststore"
)

const managedAwaitingExternal = "awaiting_external"

type managedPlan struct {
	Quorums            []quorumResult                     `json:"approved_groups,omitempty"`
	Stages             []stageRun                         `json:"stage_runs,omitempty"`
	Policy             *managed.RolloutPolicy             `json:"rollout_policy,omitempty"`
	Approval           *managed.ApprovalPolicy            `json:"approval_policy,omitempty"`
	Created            *time.Time                         `json:"created_at,omitempty"`
	Rollout            map[string]string                  `json:"rollout,omitempty"`
	Outputs            []managed.FileOutput               `json:"file_outputs,omitempty"`
	Epoch              uint64                             `json:"ca_epoch,omitempty"`
	ProjectRevision    uint64                             `json:"project_revision,omitempty"`
	ActiveGeneration   string                             `json:"active_generation,omitempty"`
	Resources          []string                           `json:"resources,omitempty"`
	External           bool                               `json:"require_external_tls,omitempty"`
	Version            int                                `json:"schema_version"`
	ID                 string                             `json:"id"`
	Kind               string                             `json:"operation"`
	Phase              string                             `json:"phase"`
	Revision           uint64                             `json:"authority_revision"`
	Project            string                             `json:"project_id,omitempty"`
	Digest             string                             `json:"project_sha256,omitempty"`
	Current            string                             `json:"issuer_sha256"`
	OldCA              string                             `json:"previous_ca_sha256,omitempty"`
	Timeout            time.Duration                      `json:"timeout_ns"`
	ComposeFile        string                             `json:"compose_file,omitempty"`
	ComposeName        string                             `json:"compose_name,omitempty"`
	ComposeDigest      string                             `json:"compose_sha256,omitempty"`
	Previous           *managed.Deployment                `json:"previous_deployment,omitempty"`
	Deployment         *managed.Deployment                `json:"staged_deployment,omitempty"`
	Overlap            *managed.Deployment                `json:"overlap_deployment,omitempty"`
	Parallel           int                                `json:"parallel,omitempty"`
	Grouped            bool                               `json:"grouped,omitempty"`
	Groups             []managedDeployGroup               `json:"groups,omitempty"`
	OverlapReady       bool                               `json:"overlap_verified,omitempty"`
	Removals           []managedTrustChange               `json:"trust_changes,omitempty"`
	TLS                *projectTLSReport                  `json:"verified_tls,omitempty"`
	Node               []nodeProbeResult                  `json:"verified_node,omitempty"`
	Host               []nodeProbeResult                  `json:"verified_host,omitempty"`
	Members            []managedRetirementMember          `json:"retirement_projects,omitempty"`
	Proofs             []managedProjectProof              `json:"verified_projects,omitempty"`
	Evidence           map[string]managedExternalEvidence `json:"external_evidence,omitempty"`
	ExternalApprovedAt *time.Time                         `json:"external_approved_at,omitempty"`
}

type managedRetirementMember struct {
	Project  string `json:"project_id"`
	Digest   string `json:"project_sha256"`
	Artifact string `json:"artifact"`
}

type managedProjectProof struct {
	Project string            `json:"project_id"`
	TLS     *projectTLSReport `json:"tls,omitempty"`
	Node    []nodeProbeResult `json:"node,omitempty"`
	Host    []nodeProbeResult `json:"host,omitempty"`
	Detail  string            `json:"detail,omitempty"`
}

type managedTrustChange struct {
	Location truststore.Location `json:"location"`
	Status   string              `json:"status"`
}

func (s managedStore) loadPlan(id string) (managedPlan, error) {
	var p managedPlan
	if !operationID.MatchString(id) {
		return p, fmt.Errorf("invalid plan ID")
	}
	if err := readCAState(s.planPath(id), &p); err != nil {
		return p, err
	}
	if !p.validPolicies() || !validManagedPlanVersion(p) || p.ID != id || (p.Kind != "deploy" && p.Kind != "retire") || p.Revision == 0 ||
		!validManagedPlanScope(p) || !p.validRollout() || !validManagedGroups(p) || !managedFingerprint(p.Current) || p.Timeout <= 0 ||
		(p.OldCA != "" && !managedFingerprint(p.OldCA)) || (p.Kind == "retire" && p.OldCA == "") ||
		(p.Previous != nil && !validManagedDeployment(p.Previous)) || (p.Deployment != nil && !validManagedDeployment(p.Deployment)) ||
		(p.Overlap != nil && !validManagedDeployment(p.Overlap)) || (p.OverlapReady && p.Overlap == nil) ||
		(p.ComposeFile != "" && (!filepath.IsAbs(p.ComposeFile) || !composeServiceName.MatchString(p.ComposeName) || !managedFingerprint(p.ComposeDigest))) {
		return p, fmt.Errorf("invalid managed plan")
	}
	switch p.Phase {
	case "planned", "staged", "removing", managedAwaitingExternal, "verified", "complete", "reverting", "reverted", "rolled_back":
	default:
		return p, fmt.Errorf("invalid managed plan phase %q", p.Phase)
	}
	return p, nil
}

func (p managedPlan) requiresDeploymentEvidence() bool {
	return p.Kind == "deploy" && (p.Version == 2 || (p.Version == 3 && p.External))
}

func validManagedPlanVersion(p managedPlan) bool {
	if p.Version == 3 {
		if p.Epoch == 0 || (p.Kind == "deploy" && (p.ProjectRevision == 0 || len(p.Resources) == 0)) || (p.Kind == "retire" && p.External) {
			return false
		}
		if !p.External {
			return p.ExternalApprovedAt == nil && p.Phase != managedAwaitingExternal
		}
	}
	if p.Version == 1 {
		return p.ExternalApprovedAt == nil && p.Phase != managedAwaitingExternal
	}
	if !p.requiresDeploymentEvidence() || p.Phase == "removing" ||
		(p.ExternalApprovedAt != nil && p.ExternalApprovedAt.IsZero()) ||
		(p.Deployment != nil && (p.Deployment.Issuer != p.Current || p.Deployment.ProjectDigest != p.Digest)) {
		return false
	}
	switch p.Phase {
	case "planned", "staged":
		return p.ExternalApprovedAt == nil
	case managedAwaitingExternal:
		return p.Deployment != nil && p.ExternalApprovedAt == nil
	case "verified", "complete":
		return p.Deployment != nil && p.ExternalApprovedAt != nil
	}
	return true
}

func validManagedPlanScope(p managedPlan) bool {
	if len(p.Members) == 0 {
		return managedID.MatchString(p.Project) && managedFingerprint(p.Digest)
	}
	if p.Kind != "retire" || len(p.Members) < 2 || p.Project != "" || p.Digest != "" {
		return false
	}
	var last string
	for _, member := range p.Members {
		if !managedID.MatchString(member.Project) || member.Project <= last ||
			!managedFingerprint(member.Digest) || !operationID.MatchString(member.Artifact) {
			return false
		}
		last = member.Project
	}
	return true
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

func (s managedStore) plan(ctx context.Context, run composeCommand, state managed.Authority, kind, project string, timeout time.Duration, parallel int, requireExternal bool, report *managedReport) error {
	ids := state.ProjectIDs()
	p := managedPlan{
		Version: 1, ID: newOperationID(), Kind: kind, Phase: "planned", Revision: state.Revision,
		Current: state.Current, OldCA: state.Previous, Timeout: timeout, Parallel: parallel,
	}
	switch {
	case kind == "retire" && len(ids) > 1:
		for _, id := range ids {
			item := p
			input, err := s.bindPlanToProject(ctx, run, state, &item, id)
			if err != nil {
				return fmt.Errorf("project %q: %w", id, err)
			}
			if err := item.validateRetirement(state, input); err != nil {
				return fmt.Errorf("project %q: %w", id, err)
			}
			p.Members = append(p.Members, managedRetirementMember{Project: id, Digest: item.Digest, Artifact: item.Previous.Artifact})
		}
	default:
		project, err := selectManagedDeploymentProject(ids, project)
		if err != nil {
			return err
		}
		input, err := s.bindPlanToProject(ctx, run, state, &p, project)
		if err != nil {
			return err
		}
		if kind == "deploy" {
			p.Policy, p.Approval = input.config.Rollout, input.config.Approval
			if p.Policy != nil && p.needsOverlapTrust(input.config) {
				return fmt.Errorf("mTLS overlap requires a whole-project deployment")
			}
		}
		if kind == "retire" {
			if err := p.validateRetirement(state, input); err != nil {
				return err
			}
		} else if input.config.Approval != nil {
			requireExternal = true
		} else if requireExternal {
			if !slices.ContainsFunc(input.config.Checks, func(check managed.Check) bool { return check.Kind == "external_tls" }) {
				return fmt.Errorf("--require-external-tls requires at least one external_tls check in the project")
			}
			p.Version = 2
		}
	}
	if state.Version == 3 {
		if p.Policy != nil || p.Approval != nil {
			now := time.Now().UTC()
			p.Created = &now
		}
		p.Version, p.Epoch, p.External = 3, state.Epoch, requireExternal
		if kind == "deploy" {
			p.ProjectRevision = state.LookupProject(p.Project).Revision
			p.ActiveGeneration = artifactID(p.Previous)
			p.Resources = managedResources(p)
		}
	}
	if err := s.savePlan(&p); err != nil {
		return err
	}
	report.Project = p.Project
	report.Plan, report.PlanID, report.Phase = &p, p.ID, p.Phase
	return nil
}

func selectManagedDeploymentProject(ids []string, project string) (string, error) {
	if len(ids) == 0 {
		return "", fmt.Errorf("register a managed project first")
	}
	if project != "" {
		return project, nil
	}
	if len(ids) != 1 {
		return "", fmt.Errorf("select a deploy project with --project ID")
	}
	return ids[0], nil
}

func (s managedStore) bindPlanToProject(ctx context.Context, run composeCommand, state managed.Authority, p *managedPlan, project string) (managedProjectInput, error) {
	input, err := s.registeredProject(state, project)
	if err != nil {
		return input, err
	}
	if state.Version == 3 && p.Kind == "deploy" {
		p.Outputs = input.fileOutputs()
	}
	p.Project, p.Digest, p.Previous = input.config.ID, input.digest, state.LookupProject(project).Deployment
	if err := s.checkOutputs(input, p.Previous); err != nil {
		return input, err
	}
	if input.composeFile != "" {
		_, _, err = s.bindCompose(ctx, run, state, p, input)
	}
	return input, err
}

func (s managedStore) bindCompose(ctx context.Context, run composeCommand, state managed.Authority, p *managedPlan, input managedProjectInput) (projectCompose, managed.ComposeConfiguration, error) {
	name := ""
	if p.Previous != nil {
		name = p.Previous.ComposeName
	}
	compose, config, err := managedComposeConfig(ctx, run, input.composeFile, name, p.Timeout)
	if err != nil {
		return compose, config, err
	}
	if err := validateManagedServices(input, config); err != nil {
		return compose, config, err
	}
	if err := s.checkComposeName(state, p.Project, compose.name); err != nil {
		return compose, config, err
	}
	p.ComposeFile, p.ComposeName, p.ComposeDigest = input.composeFile, compose.name, compose.revision
	return compose, config, nil
}

func (p managedPlan) validateRetirement(state managed.Authority, input managedProjectInput) error {
	d := state.LookupProject(p.Project).Deployment
	if p.OldCA == "" || p.OldCA != state.Previous || d == nil || d.Issuer != state.Current ||
		d.ProjectDigest != input.digest || d.ComposeDigest != p.ComposeDigest ||
		d.ComposeName != p.ComposeName || d.ComposeFile != p.ComposeFile {
		return fmt.Errorf("retirement needs an active rotation and a verified deployment of this project configuration from the current CA")
	}
	return input.retirementCoverage()
}

func (p managedPlan) retirementScopes(state managed.Authority) ([]managedPlan, error) {
	ids := state.ProjectIDs()
	if len(p.Members) == 0 {
		if len(ids) != 1 || ids[0] != p.Project {
			return nil, fmt.Errorf("the registered project set changed; make a new retirement plan")
		}
		return []managedPlan{p}, nil
	}
	memberIDs := make([]string, 0, len(p.Members))
	var scopes []managedPlan
	for _, member := range p.Members {
		memberIDs = append(memberIDs, member.Project)
		d := state.LookupProject(member.Project).Deployment
		if d == nil || d.Artifact != member.Artifact || d.ProjectDigest != member.Digest {
			return nil, fmt.Errorf("project %q no longer matches the retirement plan", member.Project)
		}
		scopes = append(scopes, managedPlan{
			Project: member.Project, Digest: member.Digest, OldCA: p.OldCA, Current: p.Current, Timeout: p.Timeout,
			ComposeFile: d.ComposeFile, ComposeName: d.ComposeName, ComposeDigest: d.ComposeDigest,
		})
	}
	if !slices.Equal(ids, memberIDs) {
		return nil, fmt.Errorf("the registered project set changed; make a new retirement plan")
	}
	return scopes, nil
}

func (s managedStore) runPlan(ctx context.Context, run composeCommand, state *managed.Authority, id, action, deployment string, report *managedReport) (result error) {
	started := time.Now()
	p, err := s.loadPlan(id)
	if err != nil {
		return err
	}
	report.Plan, report.PlanID, report.Phase = &p, p.ID, p.Phase
	report.Project = p.Project
	defer func() { report.Phase = p.Phase }()

	if state.Version == 3 && p.Version != 3 && !(p.matchesActiveDeployment(*state) && (action == "rollback" || p.Phase == "reverting" || p.Phase == "reverted")) {
		return fmt.Errorf("create a new v3 plan")
	}
	pending, lastPlan := p.reservation(*state)
	if pending != "" && pending != p.ID {
		return fmt.Errorf("plan %s must finish before running %s", pending, p.ID)
	}
	if p.Project != "" && state.LookupProject(p.Project).Registration.ID == "" {
		return fmt.Errorf("the managed project for this plan is unavailable")
	}
	if deployment != "" && p.Policy != nil {
		return fmt.Errorf("use the whole plan for a policy-controlled rollout")
	}
	if deployment != "" {
		canChange := p.Phase == "planned" || p.Phase == "staged" || (action == "rollback" && p.Phase == managedAwaitingExternal)
		if p.Version != 3 || p.Kind != "deploy" || !canChange {
			return fmt.Errorf("--deployment requires a current v3 deployment plan before confirmation")
		}
		start := action == "apply" || (action == "resume" && pending == p.ID)
		if p.Rollout == nil && (!start || p.Phase != "planned") {
			return fmt.Errorf("start a progressive rollout with apply --deployment")
		}
	}
	if p.Version == 3 && p.Phase != "rolled_back" && (p.Phase != "complete" || action == "rollback") {
		defer func() { result = s.recordRun(p, action, started, result, report) }()
	}
	if deployment != "" || (p.Rollout != nil && p.Phase == "staged" && action != "rollback") {
		return s.advanceRollout(ctx, run, state, &p, action, deployment, report)
	}
	last := pending == "" && lastPlan == p.ID
	active := pending == "" && p.matchesActiveDeployment(*state)
	if (p.Phase == "verified" && (last || active)) || (p.Phase == "reverted" && last) {
		if err := s.finalizePlan(&p); err != nil {
			return err
		}
	}
	if last {
		if p.Phase == "rolled_back" || (p.Phase == "complete" && action != "rollback") {
			return nil
		}
		if p.Kind == "retire" && state.Revision != p.Revision+1 {
			return fmt.Errorf("authority changed after this plan completed")
		}
		if p.Kind == "retire" && (action == "rollback" || p.Phase == "reverting") {
			return s.beginRollback(ctx, run, state, &p, report)
		}
	}
	if pending == p.ID && (p.Phase == "reverting" || p.Phase == "reverted") {
		return s.beginRollback(ctx, run, state, &p, report)
	}
	if active && (p.Phase == "complete" || p.Phase == "reverting") {
		if action == "rollback" || p.Phase == "reverting" {
			return s.beginRollback(ctx, run, state, &p, report)
		}
		return nil
	}
	if !p.currentFor(*state) || p.Current != state.Current {
		return fmt.Errorf("plan is stale; create a new plan")
	}
	if action == "rollback" || p.Phase == "reverting" || p.Phase == "reverted" {
		if pending == "" {
			return fmt.Errorf("only an applied plan can be rolled back")
		}
		return s.beginRollback(ctx, run, state, &p, report)
	}
	if action == "resume" && pending == "" {
		return fmt.Errorf("the plan has not been applied")
	}
	if p.Phase == "verified" {
		return s.commitPlan(state, &p)
	}
	return s.applyPlan(ctx, run, state, &p, report)
}

func (s managedStore) applyPlan(ctx context.Context, run composeCommand, state *managed.Authority, p *managedPlan, report *managedReport) error {
	var input managedProjectInput
	var compose projectCompose
	var config managed.ComposeConfiguration
	var err error
	if p.Kind == "retire" {
		if _, err := p.retirementScopes(*state); err != nil {
			return err
		}
	} else {
		input, err = s.checkedPlanProject(*state, *p)
		if err != nil {
			return err
		}
		if input.config.Rollout != nil && p.Phase == "planned" {
			return s.advanceRollout(ctx, run, state, p, "apply", "", report)
		}
		compose, config, err = p.checkedCompose(ctx, run)
		if err != nil {
			return err
		}
	}
	if pending, _ := p.reservation(*state); pending == "" && p.Phase == managedAwaitingExternal {
		return fmt.Errorf("external verification requires the reserved deployment plan")
	}
	if err := s.reservePlan(state, p); err != nil {
		return err
	}

	switch p.Kind {
	case "deploy":
		if p.Phase == managedAwaitingExternal {
			if err := requireDeploymentProofs(*p, input.config, state.ID, time.Now().UTC()); err != nil {
				return fmt.Errorf("%w: %w", errManagedExternalVerificationRequired, err)
			}
		}
		err = s.applyDeploymentPlan(ctx, compose, config, p, input, report)
		if err != nil && p.Policy != nil && len(p.Stages) > 0 {
			last := &p.Stages[len(p.Stages)-1]
			last.Reason = "final_verification_failed"
			return s.stageFailure(ctx, run, state, p, p.Policy.Stages[len(p.Policy.Stages)-1], last, report, err)
		}
	case "retire":
		err = s.applyRetirementPlan(ctx, run, state, p, report)
	}
	if err != nil {
		return fmt.Errorf("%w; plan %s can be resumed or rolled back", err, p.ID)
	}
	if p.Kind == "deploy" {
		if _, err := s.checkedPlanProject(*state, *p); err != nil {
			return err
		}
		p.Deployment.Converged = p.ComposeFile != ""
	}
	p.TLS, p.Node, p.Host = report.TLS, report.Node, report.Host
	p.Proofs = report.Projects
	if p.requiresDeploymentEvidence() {
		if p.Phase != managedAwaitingExternal {
			p.Phase = managedAwaitingExternal
			if err := s.savePlan(p); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		approvedAt := time.Now().UTC()
		approval, err := deploymentApproval(*p, input.config, state.ID, approvedAt)
		if err != nil {
			return fmt.Errorf("%w: %w", errManagedExternalVerificationRequired, err)
		}
		p.Quorums = approval.Groups
		p.ExternalApprovedAt = &approvedAt
	}
	p.Phase = "verified"
	if err := s.savePlan(p); err != nil {
		return err
	}
	return s.commitPlan(state, p)
}

func (p managedPlan) matchesActiveDeployment(state managed.Authority) bool {
	if p.Kind != "deploy" || p.Deployment == nil || state.Current != p.Current || state.Previous != p.OldCA {
		return false
	}
	d := state.LookupProject(p.Project).Deployment
	return d != nil && d.Artifact == p.Deployment.Artifact
}

func (s managedStore) checkedPlanProject(state managed.Authority, p managedPlan) (managedProjectInput, error) {
	input, err := s.registeredProject(state, p.Project)
	if err == nil {
		if p.Kind == "deploy" && (!reflect.DeepEqual(input.config.Rollout, p.Policy) || !reflect.DeepEqual(input.config.Approval, p.Approval)) {
			return input, fmt.Errorf("plan policy differs from registered configuration")
		}
		if p.Kind == "deploy" && input.config.Approval != nil && !p.requiresDeploymentEvidence() {
			return input, fmt.Errorf("plan is missing the required approval policy")
		}
		if p.Version == 3 && p.Kind == "deploy" && !reflect.DeepEqual(p.Outputs, input.fileOutputs()) {
			return input, fmt.Errorf("deployment output scope changed after planning")
		}
		if input.digest != p.Digest || input.composeFile != p.ComposeFile {
			err = fmt.Errorf("project configuration changed after planning")
		} else {
			err = s.checkOutputs(input, state.LookupProject(p.Project).Deployment)
		}
	}
	return input, err
}

func (s managedStore) reservePlan(state *managed.Authority, p *managedPlan) error {
	id := p.ID
	if state.Version == 3 && p.Kind == "deploy" {
		return s.updateReservation(state, p, false)
	}
	if state.Pending != "" {
		return nil
	}
	state.Pending = id
	return s.saveChanges(state)
}

func (s managedStore) commitPlan(state *managed.Authority, p *managedPlan) error {
	if pending, _ := p.reservation(*state); pending != p.ID {
		return fmt.Errorf("planned operation is not reserved")
	}
	if p.requiresDeploymentEvidence() && p.Phase == "verified" {
		input, err := s.checkedPlanProject(*state, *p)
		if err != nil {
			return err
		}
		// Approval is the durable verification boundary. A journal replay
		// checks proof freshness at the saved approval time.
		if p.ExternalApprovedAt == nil {
			return fmt.Errorf("the deployment has no recorded external TLS approval")
		}
		if err := requireDeploymentProofs(*p, input.config, state.ID, *p.ExternalApprovedAt); err != nil {
			return err
		}
	}
	if p.Kind == "deploy" && p.Deployment != nil && len(p.Deployment.FileOutputs()) != 0 && !(p.Rollout != nil && p.Phase == "reverted") {
		// The plan has already recorded verification. Resume can finish the
		// authority update if interruption occurs after publishing the manifest.
		target, phase := p.Deployment, "staged"
		if p.Phase == "reverted" {
			target, phase = p.rollbackDeployment(), "reverting"
		}
		if err := s.publishOutputs(p, target, phase, true); err != nil {
			return err
		}
	}
	switch {
	case p.Phase == "reverted" && p.Kind == "deploy":
		slot := state.LookupProject(p.Project)
		slot.Deployment = p.rollbackDeployment()
		state.SetProject(slot)
	case p.Phase == "reverted" && p.Kind == "retire":
		state.Previous = p.OldCA
		if n := len(state.History); n > 0 && state.History[n-1] == p.OldCA {
			state.History = state.History[:n-1]
		}
	case p.Kind == "deploy":
		slot := state.LookupProject(p.Project)
		slot.Deployment = p.Deployment
		state.SetProject(slot)
	case p.Kind == "retire":
		state.History = append(state.History, state.Previous)
		state.Previous = ""
	}
	if state.Version == 3 && p.Kind == "deploy" {
		if err := s.updateReservation(state, p, true); err != nil {
			return err
		}
		return s.finalizePlan(p)
	}
	if state.Version == 3 {
		state.Epoch++
	}
	state.Pending, state.Last = "", p.ID
	state.Revision++
	if err := s.saveChanges(state); err != nil {
		return err
	}
	return s.finalizePlan(p)
}

func (s managedStore) finalizePlan(p *managedPlan) error {
	final := *p
	if p.Phase == "reverted" {
		final.Phase = "rolled_back"
	} else {
		final.Phase = "complete"
	}
	if err := s.savePlan(&final); err != nil {
		return err
	}
	*p = final
	return nil
}

func (s managedStore) beginRollback(ctx context.Context, run composeCommand, state *managed.Authority, p *managedPlan, report *managedReport) error {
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
	if err := s.reservePlan(state, p); err != nil {
		return err
	}
	var err error
	if p.Kind == "deploy" {
		if p.Rollout != nil {
			err = s.restoreRollout(ctx, run, p, report)
		} else {
			err = s.restoreManagedDeployment(ctx, run, p, "", report)
		}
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

func writeNewManagedFile(output fileio.Output) error {
	path := output.Path
	unlock, err := fileio.LockPEMOutputs([]string{path})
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
	return fileio.WriteFiles([]fileio.Output{output})
}
