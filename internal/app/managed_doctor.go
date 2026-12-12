package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/truststore"
)

var errDoctorAttention = errors.New("managed state requires attention")

type doctorReport struct {
	Reusable    int                 `json:"reusable"`
	Renew       int                 `json:"renew"`
	Create      int                 `json:"create"`
	Pending     int                 `json:"pending_deployments"`
	Outstanding int                 `json:"outstanding_checks"`
	CA          string              `json:"ca_status"`
	Stores      []truststore.Result `json:"stores,omitempty"`
	Trusted     int                 `json:"trusted"`
	Healthy     int                 `json:"healthy_projects"`
	Projects    []doctorProject     `json:"projects"`
	Issues      []doctorIssue       `json:"issues,omitempty"`
}
type doctorProject struct {
	ID           string                      `json:"project_id"`
	Status       string                      `json:"status"`
	Certificates []managedRenewalCertificate `json:"certificates,omitempty"`
	Approval     *batchApproval              `json:"approval,omitempty"`
	Issues       []doctorIssue               `json:"issues,omitempty"`
}
type doctorIssue struct {
	Code   string   `json:"reason_code"`
	Detail string   `json:"detail"`
	Next   []string `json:"next_command"`
}

func (c managedCommand) issue(reason, detail, action string, args ...string) doctorIssue {
	return doctorIssue{reason, detail, append([]string{"mkcert", "managed", action, "--state", c.root, "--ca", c.authority}, args...)}
}

func (s managedStore) doctor(ctx context.Context, run composeCommand, a managed.Authority, c managedCommand, r *managedReport) error {
	ids := slices.Sorted(maps.Keys(a.ProjectRefs))
	a.Projects = make(map[string]managed.ProjectState)
	r.State = &a
	if !c.allProjects {
		id, err := selectManagedDeploymentProject(ids, c.project)
		if err != nil {
			return err
		}
		if a.ProjectRefs[id] == "" {
			return fmt.Errorf("unknown project %q", id)
		}
		ids = []string{id}
		r.Project = id
	}
	d := &doctorReport{CA: "healthy", Projects: []doctorProject{}}
	r.Doctor = d
	ca, err := s.deploymentCA(a.Current)
	if err != nil {
		d.CA = "unavailable"
		d.Issues = append(d.Issues, c.issue("ca_unavailable", err.Error(), "status"))
	} else if locations := a.Location[a.Current]; len(locations) > 0 {
		stores := truststore.Selection{}
		for _, loc := range locations {
			stores[loc.Store] = true
		}
		for _, row := range inspectRotationLocations(ca, stores, locations) {
			if !slices.Contains(locations, truststore.Location{Store: row.Store, Path: row.Path}) {
				continue
			}
			d.Stores = append(d.Stores, row)
			if row.Trusted != nil && *row.Trusted {
				d.Trusted++
			} else {
				d.Issues = append(d.Issues, c.issue("trust_unverified", row.Store+" "+row.Path+": "+row.State, "trust", "--stores", row.Store))
			}
		}
	}
	if a.Pending != "" {
		d.Issues = append(d.Issues, c.issue("pending_authority", "authority operation pending", "status", "--plan", a.Pending))
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		slot, err := s.readSlot(id, a.ProjectRefs[id])
		if err != nil {
			d.Projects = append(d.Projects, doctorProject{ID: id, Status: "attention", Issues: []doctorIssue{c.issue("snapshot_invalid", err.Error(), "status", "--project", id)}})
			continue
		}
		a.Projects[id] = slot
		row := s.inspectProject(ctx, run, a, c, id, ca)
		if slot.Pending != "" {
			d.Pending++
		}
		if row.Approval != nil {
			d.Outstanding += len(row.Approval.Outstanding)
		}
		for _, cert := range row.Certificates {
			switch cert.Action {
			case "reuse":
				d.Reusable++
			case "renew":
				d.Renew++
			case "create":
				d.Create++
			}
		}
		if len(row.Issues) == 0 {
			row.Status = "healthy"
			d.Healthy++
		} else {
			row.Status = "attention"
		}
		d.Projects = append(d.Projects, row)
	}
	if len(d.Issues) > 0 || d.Healthy < len(ids) {
		r.Phase = "complete"
		return errDoctorAttention
	}
	return nil
}

func (s managedStore) inspectProject(ctx context.Context, run composeCommand, a managed.Authority, c managedCommand, id string, ca *x509.Certificate) doctorProject {
	row := doctorProject{ID: id}
	slot := a.LookupProject(id)
	add := func(code, detail, op string, args ...string) {
		row.Issues = append(row.Issues, c.issue(code, detail, op, args...))
	}
	input, err := s.registeredProject(a, id)
	if err != nil {
		add("registration_invalid", err.Error(), "validate", "--config", slot.Registration.Config)
		if slot.Pending != "" {
			add("pending_plan", "restore the registered configuration before recovery", "status", "--plan", slot.Pending)
		}
		return row
	}
	d := slot.Deployment
	if err := s.checkOutputs(input, d); err != nil {
		add("invalid_outputs", err.Error(), "validate", "--config", slot.Registration.Config)
	}
	if d != nil {
		manifest, err := s.deploymentManifest(*d)
		if err == nil {
			var issuer *x509.Certificate
			issuer, err = s.deploymentCA(d.Issuer)
			if err == nil {
				err = s.verifyArtifact(*d, manifest, issuer)
			}
		}
		if err != nil {
			add("artifact_invalid", err.Error(), "status", "--project", id)
		}
		if slot.Pending == "" {
			for _, out := range d.FileOutputs() {
				if err := s.inspectPublishedFile(id, out, d); err != nil {
					add("file_invalid", out.ID+": "+err.Error(), "status", "--project", id, "--deployment", out.ID)
				}
			}
			if d.ComposeFile != "" {
				if !d.Converged {
					add("compose_not_converged", "deployment not yet converged", "diff", "--project", id)
				}
				if err := s.inspectCompose(ctx, run, *d, c.timeout); err != nil {
					add("compose_unhealthy", err.Error(), "diff", "--project", id)
				}
			}
		}
	}
	if slot.Pending != "" {
		p, err := s.loadPlan(slot.Pending)
		switch {
		case err != nil:
			add("plan_unavailable", err.Error(), "status", "--plan", slot.Pending)
		case p.Kind != "deploy" || p.Project != id || !p.currentFor(a) || p.Current != a.Current:
			add("plan_invalid", "pending plan does not match project", "status", "--plan", slot.Pending)
		case p.Phase == managedAwaitingExternal && p.requiresDeploymentEvidence():
			if p.Deployment == nil || ca == nil {
				add("candidate_unavailable", "cannot verify the staged deployment", "status", "--plan", p.ID)
				break
			}
			if err := s.verifyArtifact(*p.Deployment, input.config, ca); err != nil {
				add("candidate_invalid", err.Error(), "status", "--plan", p.ID)
				break
			}
			now := time.Now().UTC()
			approval, err := deploymentApproval(p, input.config, a.ID, now)
			row.Approval = &approval
			if err != nil && len(approval.Outstanding) == 0 {
				add("approval_invalid", err.Error(), "status", "--plan", p.ID)
			}
			for _, check := range approval.Outstanding {
				code := "approval_required"
				entry := p.Evidence[id+"/"+check]
				if !entry.Challenge.Expires.IsZero() && !entry.Challenge.Expires.After(now) {
					code = "approval_expired"
				}
				add(code, "external TLS check "+check, "challenge", "--plan", p.ID, "--project", id, "--check", check, "--out", id+"-"+check+".json")
			}
			if approval.Ready {
				add("ready_to_resume", "external proofs verified", "resume", "--plan", p.ID)
			}
		default:
			add("pending_plan", "deployment phase: "+p.Phase, "status", "--plan", p.ID)
		}
		return row
	}
	if ca == nil {
		add("ca_unavailable", "cannot assess certificate validity", "status")
		return row
	}
	decisions, err := s.prepareManagedIssuance(&managedPlan{Current: a.Current, Previous: d}, input.config, ca, time.Now())
	if err != nil {
		add("assessment_failed", err.Error(), "status", "--project", id)
		return row
	}
	needed := false
	for _, decision := range decisions {
		row.Certificates = append(row.Certificates, describeManagedRenewal(decision))
		needed = needed || decision.action != "reuse"
	}
	switch {
	case d == nil:
		add("not_deployed", "no active deployment", "plan", "--project", id)
	case d.ProjectDigest != input.digest || d.Issuer != a.Current:
		add("deployment_outdated", "registered configuration or issuer changed", "diff", "--project", id)
	case needed:
		if a.Previous != "" || a.Next != "" || a.Pending != "" {
			add("renewal_needed", "certificate replacement needed during CA operation", "status")
		} else {
			add("renewal_needed", "certificate replacement needed", "renew", "--project", id, "--check")
		}
	}
	return row
}

func (s managedStore) inspectPublishedFile(id string, out managed.FileOutput, d *managed.Deployment) error {
	if err := checkFileDirectory(out.Directory); err != nil {
		return err
	}
	var m managedFileManifest
	if err := readCAState(filepath.Join(out.Directory, managedFileManifestName), &m); err != nil {
		return err
	}
	g, err := s.publishFileGeneration(out.Directory, fileView(d, out), false)
	if err != nil {
		return err
	}
	if m.Version != 1 || m.Project != id || m.Owner != s.fileOwner(id) || m.Phase != "active" || m.Staged != nil || !reflect.DeepEqual(m.Active, g) {
		return fmt.Errorf("active file manifest differs from deployment")
	}
	return nil
}

var errComposeChanged = errors.New("Compose configuration changed")

func (s managedStore) inspectCompose(ctx context.Context, run composeCommand, d managed.Deployment, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	compose, _, err := managedComposeConfig(ctx, run, d.ComposeFile, d.ComposeName, timeout)
	if err != nil {
		return err
	}
	if compose.revision != d.ComposeDigest {
		return errComposeChanged
	}
	containers, err := compose.containerStatuses(ctx, d.Services)
	if err != nil {
		return err
	}
	ready := readyServices(containers)
	for _, service := range d.Services {
		if !ready[service] {
			return fmt.Errorf("service %q is not ready", service)
		}
	}
	return nil
}
