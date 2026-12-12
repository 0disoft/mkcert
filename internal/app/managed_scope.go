package app

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/managed/transition"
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
	case "watch":
		return lockStateMode(ctx, path, true)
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
	a, err := s.loadIndex()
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
	if project == "" && len(a.ProjectRefs) == 1 {
		for id := range a.ProjectRefs {
			project = id
		}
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
	case "diff", "status", "export-ca", "prune", "init":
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

	latest, err := s.loadProjects(p.Project)
	if err != nil {
		return err
	}
	if s.batch == nil {
		// Preserve the complete command report without rereading unchanged siblings.
		for id, hash := range latest.ProjectRefs {
			if id == p.Project {
				continue
			}
			other, ok := state.Projects[id]
			if !ok || state.ProjectRefs[id] != hash {
				other, err = s.readSlot(id, hash)
				if err != nil {
					return err
				}
			}
			latest.Projects[id] = other
		}
	}
	slot := latest.LookupProject(p.Project)
	if latest.Epoch != state.Epoch || latest.Pending != "" || slot.Revision != state.LookupProject(p.Project).Revision || slot.Registration.ID == "" {
		return fmt.Errorf("project or authority changed before publication")
	}
	change, err := transition.Reservation(slot.Pending, p.ID, commit)
	if err != nil || !change {
		return err
	}
	if commit {
		slot.Deployment = state.LookupProject(p.Project).Deployment
		slot.Pending, slot.Last, slot.Resources = "", p.ID, nil
		latest.Revision++
		slot.Revision = latest.Revision
	} else {

		resources := managedResources(*p)
		if p.Version == 3 && !slices.Equal(resources, p.Resources) {
			return fmt.Errorf("deployment resources changed")
		}
		if err := s.checkClaims(latest, p.Project, resources); err != nil {
			return err
		}
		slot.Pending, slot.Resources = p.ID, resources
	}

	latest.SetProject(slot)
	if err := s.saveChanges(&latest, p.Project); err != nil {
		return err
	}
	*state = latest
	return nil
}

func (s managedStore) checkClaims(latest managed.Authority, project string, resources []string) error {
	idx := s.batch
	if idx == nil {
		idx = newResourceIndex(latest)
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if err := idx.refresh(s, latest); err != nil {
		return err
	}
	return idx.checkClaims(project, resources)
}

func (idx *resourceIndex) checkClaims(project string, resources []string) error {
	for id, claim := range idx.entries {
		if id == project {
			continue
		}
		claimed := claim.resources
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
	return nil
}

// Entries contain only claims, never mutable deployment objects. The shared
// authority lock fixes registry membership throughout an independent batch.
type resourceIndex struct {
	mu      sync.Mutex
	entries map[string]resourceClaim
}
type resourceClaim struct {
	hash      string
	resources []string
}

func newResourceIndex(a managed.Authority) *resourceIndex {
	idx := &resourceIndex{entries: make(map[string]resourceClaim, len(a.Projects))}
	for id, slot := range a.Projects {
		idx.set(id, a.ProjectRefs[id], slot)
	}
	return idx
}
func (idx *resourceIndex) set(id, hash string, slot managed.ProjectState) {
	claims := slices.Clone(slot.Resources)
	if d := slot.Deployment; d != nil {
		claims = append(claims, managedResources(managedPlan{Project: id, Previous: d})...)
	}
	idx.entries[id] = resourceClaim{hash, claims}
}
func (idx *resourceIndex) refresh(s managedStore, a managed.Authority) error {
	for id, hash := range a.ProjectRefs {
		if idx.entries[id].hash == hash {
			continue
		}
		slot, ok := a.Projects[id]
		if !ok {
			var err error
			slot, err = s.readSlot(id, hash)
			if err != nil {
				return err
			}
		}
		idx.set(id, hash, slot)
	}
	return nil
}
func (s managedStore) checkComposeName(a managed.Authority, project, name string) error {
	if s.batch == nil {
		return a.CheckComposeProjectName(project, name)
	}
	idx := s.batch
	idx.mu.Lock()
	defer idx.mu.Unlock()
	latest, err := s.loadIndex()
	if err != nil {
		return err
	}
	if err := idx.refresh(s, latest); err != nil {
		return err
	}
	for id, claim := range idx.entries {
		if id != project && slices.Contains(claim.resources, "compose/"+name) {
			return fmt.Errorf("Compose project name %q already belongs to managed project %q", name, id)
		}
	}
	return nil
}
