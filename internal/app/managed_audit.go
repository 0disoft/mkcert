package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
)

type planRun struct {
	ID        string       `json:"execution_id,omitempty"`
	Status    string       `json:"status,omitempty"`
	Operation string       `json:"operation"`
	Started   time.Time    `json:"started_at"`
	Duration  int64        `json:"duration_ms"`
	Phase     string       `json:"phase"`
	Reason    string       `json:"reason_code,omitempty"`
	Checks    []auditCheck `json:"checks,omitempty"`
}
type auditCheck struct {
	Project string `json:"project_id,omitempty"`
	ID      string `json:"id"`
	Status  string `json:"status"`
	Reason  string `json:"reason_code,omitempty"`
}
type auditReport struct {
	NextCursor string      `json:"next_cursor,omitempty"`
	Plans      []auditPlan `json:"plans"`
}
type auditPlan struct {
	Quorums      []quorumResult          `json:"approved_groups,omitempty"`
	Groups       []managedDeployGroup    `json:"groups,omitempty"`
	ID           string                  `json:"plan_id"`
	Project      string                  `json:"project_id,omitempty"`
	Members      []string                `json:"projects,omitempty"`
	Operation    string                  `json:"operation"`
	Phase        string                  `json:"phase"`
	Created      *time.Time              `json:"created_at,omitempty"`
	Certificates []auditCertificate      `json:"certificates,omitempty"`
	Stages       []stageRun              `json:"stages,omitempty"`
	Destinations map[string]string       `json:"deployments,omitempty"`
	Evidence     map[string]string       `json:"evidence,omitempty"`
	Approved     *time.Time              `json:"approved_at,omitempty"`
	Checks       []auditCheck            `json:"checks,omitempty"`
	Runs         []planRun               `json:"runs,omitempty"`
	Policy       *managed.RolloutPolicy  `json:"rollout,omitempty"`
	Approval     *managed.ApprovalPolicy `json:"approval,omitempty"`
}
type auditCertificate struct {
	ID        string `json:"id"`
	Action    string `json:"action"`
	Previous  string `json:"previous_sha256,omitempty"`
	Candidate string `json:"candidate_sha256,omitempty"`
}

func auditChecks(project string, tls *projectTLSReport, node, host []nodeProbeResult, proofs []managedProjectProof) []auditCheck {
	var rows []auditCheck
	if tls != nil {
		for _, r := range tls.Results {
			rows = append(rows, auditCheck{project, r.CheckID, r.Status, r.ReasonCode})
		}
	}
	for _, r := range slices.Concat(node, host) {
		rows = append(rows, auditCheck{project, r.ID, r.Status, r.ReasonCode})
	}
	for _, proof := range proofs {
		rows = append(rows, auditChecks(proof.Project, proof.TLS, proof.Node, proof.Host, nil)...)
	}
	return rows
}

func (s managedStore) recordRun(p managedPlan, action string, start time.Time, result error, r *managedReport) error {
	r.executionResult = executionResult{ExecutionID: newOperationID(), DeploymentStatus: p.Phase, AuditStatus: "failed"}
	run := planRun{ID: r.ExecutionID, Status: "success", Operation: action, Started: start.UTC(), Duration: time.Since(start).Milliseconds(), Checks: auditChecks(p.Project, r.TLS, r.Node, r.Host, r.Projects)}
	saved, err := s.loadPlan(p.ID)
	if err != nil {
		return errors.Join(result, err)
	}
	run.Phase = saved.Phase
	if result != nil {
		run.Status = "failed"
	}
	switch {
	case errors.Is(result, errManagedExternalVerificationRequired):
		run.Status = managedAwaitingExternal
		run.Reason = "external_verification_required"
	case errors.Is(result, context.Canceled):
		run.Reason = "cancelled"
	case errors.Is(result, context.DeadlineExceeded):
		run.Reason = "timeout"
	case result != nil:
		run.Reason = action + "_failed"
		if n := len(saved.Stages); n > 0 && saved.Stages[n-1].Reason != "" {
			run.Reason = saved.Stages[n-1].Reason
		}
	case action == "rollback":
		run.Reason = "operator_requested"
	}
	r.DeploymentStatus = saved.Phase
	before := s.executionStamp(p.ID)
	if err := s.appendRun(p.ID, run); err != nil {
		if result == nil {
			r.Reason = "audit_write_failed"
		}
		return errors.Join(result, fmt.Errorf("record %s audit (plan phase %s): %w", p.ID, saved.Phase, err))
	}
	r.AuditStatus = "recorded"
	s.cacheExecution(saved, &run, before)
	return result
}

func (s managedStore) audit(c managedCommand, r *managedReport) error {
	var plans []managedPlan
	var next string
	if c.action == "inspect" {
		p, err := s.loadPlan(c.planID)
		if err != nil {
			return err
		}
		plans = []managedPlan{p}
		r.PlanID, r.Project = p.ID, p.Project
	} else {
		var err error
		plans, next, err = s.historyPage(c)
		if err != nil {
			return err
		}
		r.Project = c.project
	}
	audit := &auditReport{NextCursor: next, Plans: []auditPlan{}}
	for _, p := range plans {
		row := auditPlan{Quorums: p.Quorums, ID: p.ID, Project: p.Project, Operation: p.Kind, Phase: p.Phase, Created: p.Created, Stages: p.Stages, Destinations: p.Rollout, Approved: p.ExternalApprovedAt, Policy: p.Policy, Approval: p.Approval}
		for _, member := range p.Members {
			row.Members = append(row.Members, member.Project)
		}
		if c.project != "" && p.Project != c.project && !slices.Contains(row.Members, c.project) {
			continue
		}
		runs, err := s.readRuns(p.ID)
		if err != nil {
			return err
		}
		row.Runs = runs
		if p.Kind == "deploy" && p.Deployment != nil {
			var prior map[string]string
			if p.Previous != nil {
				prior = p.Previous.Leaves
			}
			ids := maps.Clone(p.Deployment.Leaves)
			maps.Copy(ids, prior)
			for _, id := range slices.Sorted(maps.Keys(ids)) {
				item := auditCertificate{ID: id, Previous: prior[id], Candidate: p.Deployment.Leaves[id], Action: "renew"}
				switch {
				case item.Previous == "":
					item.Action = "create"
				case item.Candidate == "":
					item.Action = "remove"
				case item.Previous == item.Candidate:
					item.Action = "reuse"
				}
				row.Certificates = append(row.Certificates, item)
			}
		}
		for _, group := range p.Groups {
			group.Detail = ""
			row.Groups = append(row.Groups, group)
		}
		row.Checks = auditChecks(p.Project, p.TLS, p.Node, p.Host, p.Proofs)
		row.Evidence = map[string]string{}
		for id, e := range p.Evidence {
			row.Evidence[id] = "challenged"
			if e.Proof != nil {
				row.Evidence[id] = "submitted"
			}
		}
		audit.Plans = append(audit.Plans, row)
	}
	r.Audit = audit
	return nil
}
