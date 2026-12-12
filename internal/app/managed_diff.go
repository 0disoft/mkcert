package app

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
)

type deploymentDiff struct {
	Recovery       *recoveryPreview            `json:"recovery,omitempty"`
	Rollout        *managed.RolloutPolicy      `json:"rollout,omitempty"`
	Approval       *managed.ApprovalPolicy     `json:"approval,omitempty"`
	Changed        bool                        `json:"configuration_changed"`
	Removed        []string                    `json:"removed_certificates,omitempty"`
	Certificates   []managedRenewalCertificate `json:"certificates"`
	Deployments    []destinationChange         `json:"deployments"`
	ExternalChecks []string                    `json:"external_checks,omitempty"`
	Required       bool                        `json:"require_external_tls"`
	Create         int                         `json:"create"`
	Renew          int                         `json:"renew"`
	Reuse          int                         `json:"reuse"`
	Affected       int                         `json:"affected"`
	Unknown        int                         `json:"unknown"`
}
type destinationChange struct {
	Phase    string   `json:"phase,omitempty"`
	ID       string   `json:"deployment_id"`
	Kind     string   `json:"kind"`
	Action   string   `json:"action"`
	Services []string `json:"services,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

func (s managedStore) diff(ctx context.Context, run composeCommand, a managed.Authority, c managedCommand, r *managedReport) error {
	if c.planID != "" {
		return s.recoveryDiff(a, c, r)
	}
	id, err := selectManagedDeploymentProject(a.ProjectIDs(), c.project)
	if err != nil {
		return err
	}
	r.Project = id
	if pending := a.PendingFor(id); pending != "" {
		return fmt.Errorf("resolve pending plan %s before previewing a new deployment", pending)
	}
	input, err := s.registeredProject(a, id)
	if err != nil {
		return err
	}
	p := managedPlan{Version: 3, Kind: "deploy", Project: id, Current: a.Current, OldCA: a.Previous, Previous: a.LookupProject(id).Deployment, Outputs: input.fileOutputs(), Timeout: c.timeout, Parallel: c.parallel}
	if err := s.checkOutputs(input, p.Previous); err != nil {
		return err
	}
	ca, err := s.deploymentCA(a.Current)
	if err != nil {
		return err
	}
	decisions, err := s.prepareManagedIssuance(&p, input.config, ca, time.Now())
	if err != nil {
		return err
	}
	result := &deploymentDiff{Rollout: input.config.Rollout, Approval: input.config.Approval, Required: c.requireExternalTLS || input.config.Approval != nil, Deployments: []destinationChange{}}
	result.Changed = p.Previous == nil || p.Previous.ProjectDigest != input.digest
	if p.Previous != nil {
		remaining := maps.Clone(p.Previous.Leaves)
		for _, decision := range decisions {
			delete(remaining, decision.spec.ID)
		}
		result.Removed = slices.Sorted(maps.Keys(remaining))
	}
	for _, decision := range decisions {
		result.Certificates = append(result.Certificates, describeManagedRenewal(decision))
		switch decision.action {
		case "reuse":
			result.Reuse++
		case "renew":
			result.Renew++
		case "create":
			result.Create++
		}
	}
	for _, check := range input.config.Checks {
		if check.Kind == "external_tls" {
			result.ExternalChecks = append(result.ExternalChecks, check.ID)
		}
	}
	if result.Required && len(result.ExternalChecks) == 0 {
		return fmt.Errorf("--require-external-tls requires at least one external_tls check in the project")
	}
	add := func(row destinationChange) {
		if c.deployment != "" && row.ID != c.deployment {
			return
		}
		result.Deployments = append(result.Deployments, row)
		switch row.Action {
		case "unknown":
			result.Unknown++
		case "unchanged":
		default:
			result.Affected++
		}
	}
	for _, out := range p.Outputs {
		// Full apply always publishes a fresh file generation, even on PEM reuse.
		action := "update"
		if fileView(p.Previous, out) == nil {
			action = "create"
		}
		add(destinationChange{ID: out.ID, Kind: "file", Action: action})
	}
	if input.composeFile != "" {
		row := s.previewCompose(ctx, run, a, &p, input, decisions)
		add(row)
		if p.Previous != nil && p.ComposeDigest != "" && p.Previous.ComposeDigest != p.ComposeDigest {
			result.Changed = true
		}
	} else if p.Previous != nil && p.Previous.ComposeFile != "" {
		oldID := p.Previous.ComposeID
		if oldID == "" {
			oldID = "default"
		}
		add(destinationChange{ID: oldID, Kind: "compose", Action: "detach", Detail: "previous services are not stopped by apply"})
	}
	if c.deployment != "" && len(result.Deployments) == 0 {
		return fmt.Errorf("unknown deployment %q", c.deployment)
	}
	if err := s.checkClaims(a, id, managedResources(p)); err != nil {
		return err
	}
	r.Diff = result
	return ctx.Err()
}

func (s managedStore) previewCompose(ctx context.Context, run composeCommand, a managed.Authority, p *managedPlan, input managedProjectInput, decisions []managedIssuanceDecision) destinationChange {
	row := destinationChange{ID: input.composeID, Kind: "compose", Action: "unknown"}
	if row.ID == "" {
		row.ID = "default"
	}
	compose, cfg, err := s.bindCompose(ctx, run, a, p, input)
	if err != nil {
		row.Detail = err.Error()
		return row
	}
	// The empty artifact ID stands for the future, distinct generation. Only
	// identical mount paths can skip a running Compose dependency group.
	d := &managed.Deployment{ComposeFile: p.ComposeFile, ComposeName: p.ComposeName, ComposeDigest: p.ComposeDigest, CertificateArtifacts: map[string]string{}}
	for _, target := range input.config.Targets {
		d.Services = append(d.Services, target.Service)
	}
	p.Deployment = d
	mtls, roots := input.config.MTLSCertificates(), applicationTrustRoots(p.Current, p.OldCA)
	for _, decision := range decisions {
		if decision.action == "reuse" && p.reusesDirectory(decision, mtls, roots) {
			d.CertificateArtifacts[decision.spec.ID] = p.Previous.CertificateArtifact(decision.spec.ID)
		}
	}
	// Policy stages converge the whole Compose destination, even on PEM reuse.
	if input.config.Rollout == nil && !p.needsOverlapTrust(input.config) {
		if _, err := s.assessComposeGroups(ctx, compose, p, input.config, cfg); err != nil {
			row.Detail = err.Error()
			return row
		}
	}
	if p.Grouped {
		for _, g := range p.Groups {
			row.Services = append(row.Services, g.Services...)
		}
	} else {
		row.Services = d.Services
	}
	slices.Sort(row.Services)
	row.Action = "converge"
	if len(row.Services) == 0 {
		row.Action = "unchanged"
	}
	return row
}
