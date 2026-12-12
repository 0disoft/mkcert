package app

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

func artifactID(d *managed.Deployment) string {
	if d == nil {
		return ""
	}
	return d.Artifact
}

func (p managedPlan) reservation(a managed.Authority) (string, string) {
	if a.Version == 3 && p.Kind == "deploy" {
		slot := a.LookupProject(p.Project)
		return a.PendingFor(p.Project), slot.Last
	}
	return a.Pending, a.Last
}

func (p managedPlan) currentFor(a managed.Authority) bool {
	if a.Version != 3 {
		return p.Revision == a.Revision
	}
	if p.Version != 3 || p.Epoch != a.Epoch {
		return false
	}
	if p.Kind == "retire" {
		return p.Revision == a.Revision
	}
	slot := a.LookupProject(p.Project)
	return slot.Revision == p.ProjectRevision && artifactID(slot.Deployment) == p.ActiveGeneration
}

func managedResources(p managedPlan) []string {
	resources := []string{"project/" + p.Project}
	if p.ComposeName != "" {
		resources = append(resources, "compose/"+p.ComposeName)
	}
	outputs := p.Outputs
	if p.Version < 3 && p.Deployment != nil {
		outputs = p.Deployment.FileOutputs()
	}
	for _, out := range outputs {
		resources = append(resources, "file/"+projectPathKey(out.Directory))
	}
	if p.Previous != nil {
		if p.Previous.ComposeName != "" {
			resources = append(resources, "compose/"+p.Previous.ComposeName)
		}
		for _, out := range p.Previous.FileOutputs() {
			resources = append(resources, "file/"+projectPathKey(out.Directory))
		}
	}
	slices.Sort(resources)
	return slices.Compact(resources)
}

// Registry and trust changes take the exclusive authority lock. A deployment
// holds a shared lock and one project lock, then briefly serializes publication.
func (s managedStore) commandLock(ctx context.Context, c managedCommand) (func(), error) {
	path := filepath.Join(s.dir, "lock")
	exclusive := func() (func(), error) { return lockCAStateContext(ctx, path) }
	switch c.action {
	case "plan", "apply", "resume", "rollback", "challenge", "submit", "renew", "status":
	default:
		return exclusive()
	}
	if c.independent {
		return lockStateMode(ctx, path, true)
	}
	if c.allProjects || c.operation == "retire" {
		return exclusive()
	}
	release, err := lockStateMode(ctx, path, true)
	if err != nil {
		return nil, err
	}
	a, err := s.load()
	if err != nil || a.Version != 3 {
		release()
		return exclusive()
	}
	project := c.project
	if c.planID != "" {
		p, err := s.loadPlan(c.planID)
		if err != nil {
			release()
			return nil, err
		}
		if p.Kind == "retire" {
			release()
			return exclusive()
		}
		project = p.Project
	} else if c.action == "status" {
		return release, nil
	}
	if project == "" && len(a.Projects) == 1 {
		project = a.ProjectIDs()[0]
	}
	if !managedID.MatchString(project) {
		release()
		return exclusive()
	}
	unlock, err := s.lockProject(ctx, project)
	if err != nil {
		release()
		return nil, err
	}
	return func() { unlock(); release() }, nil
}

func (s managedStore) lockProject(ctx context.Context, id string) (func(), error) {
	return lockCAStateContext(ctx, filepath.Join(s.dir, "projects", id, "lock"))
}

func (s managedStore) checkScope(c managedCommand, a managed.Authority) error {
	switch c.action {
	case "status", "export-ca", "prune", "init":
		return nil
	case "register", "unregister":
		return nil
	case "renew":
		if c.allProjects {
			return nil
		}
	case "plan":
		if c.operation == "deploy" {
			id, err := selectManagedDeploymentProject(a.ProjectIDs(), c.project)
			if err != nil {
				return err
			}
			if pending := a.PendingFor(id); pending != "" {
				return fmt.Errorf("resolve pending plan %s with managed resume or rollback", pending)
			}
			return nil
		}
	case "apply", "resume", "rollback", "challenge", "submit":
		p, err := s.loadPlan(c.planID)
		if err != nil {
			return err
		}
		if p.Kind == "deploy" {
			if a.Pending != "" {
				return fmt.Errorf("resolve pending CA plan %s", a.Pending)
			}
			return nil
		}
		if a.Pending == p.ID {
			return nil
		}
	}
	if c.action != "renew" {
		if pending := a.PendingFor(""); pending != "" {
			return fmt.Errorf("resolve pending plan %s with managed resume or rollback", pending)
		}
	}
	return nil
}

func (s managedStore) updateReservation(state *managed.Authority, p *managedPlan, commit bool) error {
	unlock, err := lockCAState(filepath.Join(s.dir, "publish.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	latest, err := s.load()
	if err != nil {
		return err
	}
	slot := latest.LookupProject(p.Project)
	if latest.Epoch != state.Epoch || latest.Pending != "" || slot.Revision != state.LookupProject(p.Project).Revision || slot.Registration.ID == "" {
		return fmt.Errorf("project or authority changed before publication")
	}
	if commit {
		if slot.Pending != p.ID {
			return fmt.Errorf("project reservation changed")
		}
		slot.Deployment = state.LookupProject(p.Project).Deployment
		slot.Pending, slot.Last, slot.Resources = "", p.ID, nil
		latest.Revision++
		slot.Revision = latest.Revision
	} else {
		if slot.Pending != "" && slot.Pending != p.ID {
			return fmt.Errorf("project reserved by plan %s", slot.Pending)
		}
		if slot.Pending == p.ID {
			return nil
		}
		resources := managedResources(*p)
		if p.Version == 3 && !slices.Equal(resources, p.Resources) {
			return fmt.Errorf("deployment resources changed")
		}
		for id, other := range latest.Projects {
			if id == p.Project {
				continue
			}
			claimed := slices.Clone(other.Resources)
			if d := other.Deployment; d != nil {
				claimed = append(claimed, managedResources(managedPlan{Project: id, Previous: d})...)
			}
			for _, resource := range resources {
				if slices.ContainsFunc(claimed, func(other string) bool {
					a, isFile := strings.CutPrefix(resource, "file/")
					b, otherFile := strings.CutPrefix(other, "file/")
					return resource == other || (isFile && otherFile && (fileio.PathInside(a, b) || fileio.PathInside(b, a)))
				}) {
					return fmt.Errorf("resource %q belongs to managed project %q", resource, id)
				}
			}
		}
		slot.Pending, slot.Resources = p.ID, resources
	}
	latest.SetProject(slot)
	if err := s.save(&latest); err != nil {
		return err
	}
	*state = latest
	return nil
}
