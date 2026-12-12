package app

import (
	"filippo.io/mkcert/internal/managed"
)

type deploymentView struct {
	Artifact     string            `json:"artifact"`
	Issuer       string            `json:"issuer_sha256"`
	Leaves       map[string]string `json:"leaves"`
	Destinations []string          `json:"deployment_ids,omitempty"`
}
type projectView struct {
	Revision   uint64          `json:"revision"`
	Digest     string          `json:"project_sha256"`
	Pending    string          `json:"pending_plan,omitempty"`
	Last       string          `json:"last_completed_plan,omitempty"`
	Deployment *deploymentView `json:"deployment,omitempty"`
}
type authorityView struct {
	Current          string                 `json:"current_sha256"`
	Next             string                 `json:"next_sha256,omitempty"`
	Previous         string                 `json:"previous_sha256,omitempty"`
	Epoch            uint64                 `json:"ca_epoch"`
	RegistryRevision uint64                 `json:"registry_revision"`
	Pending          string                 `json:"pending_plan,omitempty"`
	Projects         map[string]projectView `json:"projects"`
}
type planView struct {
	Overlap      *deploymentView         `json:"overlap_deployment,omitempty"`
	OverlapReady bool                    `json:"overlap_verified,omitempty"`
	SingleTrust  bool                    `json:"single_trust,omitempty"`
	Policy       *managed.RolloutPolicy  `json:"rollout_policy,omitempty"`
	Approval     *managed.ApprovalPolicy `json:"approval_policy,omitempty"`
	Stages       []stageRun              `json:"stage_runs,omitempty"`
	Rollout      map[string]string       `json:"rollout,omitempty"`
	Version      int                     `json:"schema_version"`
	ID           string                  `json:"id"`
	Operation    string                  `json:"operation"`
	Project      string                  `json:"project_id,omitempty"`
	Phase        string                  `json:"phase"`
	Epoch        uint64                  `json:"ca_epoch"`
	Revision     uint64                  `json:"project_revision,omitempty"`
	Resources    []string                `json:"resources,omitempty"`
	Groups       []managedDeployGroup    `json:"groups,omitempty"`
	Staged       *deploymentView         `json:"staged_deployment,omitempty"`
	Required     bool                    `json:"require_external_tls,omitempty"`
	Evidence     map[string]string       `json:"evidence,omitempty"`
}
type managedSummary struct {
	Ready     int `json:"ready_to_resume,omitempty"`
	Skipped   int `json:"skipped,omitempty"`
	Completed int `json:"completed"`
	Awaiting  int `json:"awaiting_external"`
	Failed    int `json:"failed"`
	NotRun    int `json:"not_run"`
	Needed    int `json:"renewal_needed"`
}
type managedResponse struct {
	Rotation     *managedRotationRun `json:"rotation,omitempty"`
	RotationPlan *rotationInspection `json:"rotation_plan,omitempty"`
	Batch        *evidenceSummary    `json:"batch,omitempty"`
	executionResult
	Audit  *auditReport    `json:"audit,omitempty"`
	Diff   *deploymentDiff `json:"diff,omitempty"`
	Doctor *doctorReport   `json:"doctor,omitempty"`

	Version     int                   `json:"schema_version"`
	Operation   string                `json:"operation"`
	Status      string                `json:"status"`
	CA          string                `json:"ca_id,omitempty"`
	Project     string                `json:"project_id,omitempty"`
	PlanID      string                `json:"plan_id,omitempty"`
	Phase       string                `json:"phase"`
	Reason      string                `json:"reason_code"`
	Detail      string                `json:"detail,omitempty"`
	Summary     *managedSummary       `json:"summary,omitempty"`
	Authority   *authorityView        `json:"authority,omitempty"`
	Plan        *planView             `json:"plan,omitempty"`
	TLS         *projectTLSReport     `json:"tls,omitempty"`
	Node        []nodeProbeResult     `json:"node,omitempty"`
	Host        []nodeProbeResult     `json:"host,omitempty"`
	Trust       *publicTrustReport    `json:"trust,omitempty"`
	Projects    []managedProjectProof `json:"project_checks,omitempty"`
	VerifierKey string                `json:"verifier_key,omitempty"`
	Validation  *managedValidation    `json:"validation,omitempty"`
	Prune       *managedPruneReport   `json:"prune,omitempty"`
	Renewal     *managedRenewalReport `json:"renewal,omitempty"`
}

func viewDeployment(d *managed.Deployment) *deploymentView {
	if d == nil {
		return nil
	}
	v := &deploymentView{Artifact: d.Artifact, Issuer: d.Issuer, Leaves: d.Leaves}
	v.Destinations = d.DestinationIDs()
	return v
}

func (r managedReport) public() any {
	if r.State != nil && r.State.Version == 1 && r.Action != "upgrade" {
		return r
	}
	v := managedResponse{Rotation: r.Rotation, RotationPlan: r.RotationPlan, Batch: r.Batch, executionResult: r.executionResult, Audit: r.Audit, Diff: r.Diff, Doctor: r.Doctor, Version: 3, Operation: r.Action, Status: r.Reason, CA: r.CA, Project: r.Project, PlanID: r.PlanID, Phase: r.Phase, Reason: r.Reason, Detail: r.Detail, TLS: r.TLS, Node: r.Node, Host: r.Host, Trust: r.Trust, Projects: r.Projects, VerifierKey: r.VerifierKey, Validation: r.Validation, Prune: r.Prune, Renewal: r.Renewal}
	if a := r.State; a != nil {
		av := &authorityView{Current: a.Current, Next: a.Next, Previous: a.Previous, Epoch: a.Epoch, RegistryRevision: a.RegistryRevision, Pending: a.Pending, Projects: map[string]projectView{}}
		for id, slot := range a.ProjectRegistry() {
			deployment := viewDeployment(slot.Deployment)
			if r.destination != "" && deployment != nil {
				deployment.Destinations = []string{r.destination}
			}
			av.Projects[id] = projectView{slot.Revision, slot.Registration.Digest, slot.Pending, slot.Last, deployment}
		}
		v.Authority = av
	}
	if p := r.Plan; p != nil {
		pv := &planView{Overlap: viewDeployment(p.Overlap), OverlapReady: p.OverlapReady, SingleTrust: p.SingleTrust, Policy: p.Policy, Approval: p.Approval, Stages: p.Stages, Rollout: p.Rollout, Version: p.Version, ID: p.ID, Operation: p.Kind, Project: p.Project, Phase: p.Phase, Epoch: p.Epoch, Revision: p.ProjectRevision, Resources: p.Resources, Groups: p.Groups, Staged: viewDeployment(p.Deployment), Required: p.requiresDeploymentEvidence(), Evidence: map[string]string{}}
		for key, e := range p.Evidence {
			pv.Evidence[key] = "issued"
			if e.Proof != nil {
				pv.Evidence[key] = "submitted"
			}
		}
		v.Plan = pv
	}
	if r.Renewal != nil && len(r.Renewal.Projects) > 0 {
		summary := &managedSummary{}
		for _, row := range r.Renewal.Projects {
			switch row.Status {
			case "not_run":
				summary.NotRun++
			case managedAwaitingExternal:
				summary.Awaiting++
				if row.Approval != nil && row.Approval.Ready {
					summary.Ready++
				}
			case "skipped":
				summary.Skipped++
			case "renewal_needed":
				summary.Needed++
			case "up_to_date", "applied", "resumed":
				summary.Completed++
			default:
				summary.Failed++
			}
		}
		v.Summary = summary
		if summary.Completed > 0 && summary.Failed+summary.Awaiting+summary.NotRun > 0 || (r.Renewal.Independent && summary.Failed > 0 && summary.Awaiting+summary.Needed > 0) {
			v.Status = "partial"
		}
	}
	return v
}
