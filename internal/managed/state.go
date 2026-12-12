package managed

import (
	"fmt"
	"maps"
	"slices"

	"filippo.io/mkcert/internal/truststore"
)

type Authority struct {
	ProjectRefs      map[string]string `json:"project_snapshots,omitempty"`
	Migration        *Migration        `json:"migration,omitempty"`
	Epoch            uint64            `json:"ca_epoch,omitempty"`
	RegistryRevision uint64            `json:"registry_revision,omitempty"`

	Version    int                              `json:"schema_version"`
	ID         string                           `json:"ca_id"`
	Revision   uint64                           `json:"revision"`
	Current    string                           `json:"current_sha256"`
	Next       string                           `json:"next_sha256,omitempty"`
	Previous   string                           `json:"previous_sha256,omitempty"`
	History    []string                         `json:"history,omitempty"`
	Location   map[string][]truststore.Location `json:"verified_trust_locations,omitempty"`
	Project    *Registration                    `json:"project,omitempty"`
	Deployment *Deployment                      `json:"deployment,omitempty"`
	Projects   map[string]ProjectState          `json:"projects,omitempty"`
	Pending    string                           `json:"pending_plan,omitempty"`
	Last       string                           `json:"last_completed_plan,omitempty"`
}

type ProjectState struct {
	Revision     uint64       `json:"revision,omitempty"`
	Pending      string       `json:"pending_plan,omitempty"`
	Last         string       `json:"last_completed_plan,omitempty"`
	Resources    []string     `json:"reserved_resources,omitempty"`
	Registration Registration `json:"registration"`
	Deployment   *Deployment  `json:"deployment,omitempty"`
}

func (a Authority) ProjectRegistry() map[string]ProjectState {
	if a.Project != nil {
		return map[string]ProjectState{a.Project.ID: {Registration: *a.Project, Deployment: a.Deployment}}
	}
	return a.Projects
}

func (a Authority) ProjectIDs() []string {
	return slices.Sorted(maps.Keys(a.ProjectRegistry()))
}

func (a Authority) LookupProject(id string) ProjectState {
	return a.ProjectRegistry()[id]
}

func (a *Authority) SetProject(p ProjectState) {
	registry := a.ProjectRegistry()
	if registry == nil {
		registry = make(map[string]ProjectState)
	}
	registry[p.Registration.ID] = p
	a.SetProjectRegistry(registry)
}

func (a *Authority) SetProjectRegistry(registry map[string]ProjectState) {
	// Keep the original wire formats for clients that read authority.json or status.
	a.Project, a.Deployment, a.Projects = nil, nil, nil
	if a.Version == 3 || len(registry) > 1 {
		a.Projects = registry
		return
	}
	for _, project := range registry {
		a.Project, a.Deployment = &project.Registration, project.Deployment
	}
}

type Registration struct {
	ID     string `json:"id"`
	Config string `json:"config"`
	Digest string `json:"sha256"`
}

type Deployment struct {
	ComposeID            string            `json:"compose_id,omitempty"`
	Outputs              []FileOutput      `json:"file_outputs,omitempty"`
	Artifact             string            `json:"artifact"`
	Issuer               string            `json:"issuer_sha256"`
	ComposeFile          string            `json:"compose_file,omitempty"`
	ComposeName          string            `json:"compose_name,omitempty"`
	ComposeDigest        string            `json:"compose_sha256,omitempty"`
	FileDirectory        string            `json:"file_directory,omitempty"`
	Services             []string          `json:"services,omitempty"`
	Leaves               map[string]string `json:"leaves"`
	ProjectDigest        string            `json:"project_sha256"`
	TrustRoots           []string          `json:"application_trust_roots,omitempty"`
	Converged            bool              `json:"compose_converged,omitempty"`
	CertificateArtifacts map[string]string `json:"certificate_artifacts,omitempty"`
}

func (d Deployment) CertificateArtifact(id string) string {
	if artifact := d.CertificateArtifacts[id]; artifact != "" {
		return artifact
	}
	return d.Artifact
}

type Migration struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Revision    uint64 `json:"revision"`
	Token       string `json:"token"`
}

func (a Authority) PendingFor(project string) string {
	if a.Pending != "" {
		return a.Pending
	}
	if project != "" {
		return a.LookupProject(project).Pending
	}
	for _, id := range a.ProjectIDs() {
		if pending := a.LookupProject(id).Pending; pending != "" {
			return pending
		}
	}
	return ""
}

func (state Authority) CheckComposeProjectName(project, name string) error {
	for _, id := range state.ProjectIDs() {
		slot := state.LookupProject(id)
		if id != project && ((slot.Deployment != nil && slot.Deployment.ComposeName == name) || slices.Contains(slot.Resources, "compose/"+name)) {
			return fmt.Errorf("Compose project name %q already belongs to managed project %q", name, id)
		}
	}
	return nil
}

func (d Deployment) FileOutputs() []FileOutput {
	if d.FileDirectory != "" {
		return []FileOutput{{ID: "default", Directory: d.FileDirectory}}
	}
	return d.Outputs
}

func (d Deployment) DestinationIDs() []string {
	var ids []string
	for _, out := range d.FileOutputs() {
		ids = append(ids, out.ID)
	}
	if d.ComposeFile != "" {
		id := d.ComposeID
		if id == "" {
			id = "default"
		}
		ids = append(ids, id)
	}
	return ids
}
