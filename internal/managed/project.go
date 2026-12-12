package managed

import (
	"slices"
)

const ProjectSchema = 6

type RolloutPolicy struct {
	Stages    []Stage `json:"stages"`
	OnFailure string  `json:"on_failure"`
}
type ObservationPolicy struct {
	Duration                   string `json:"duration"`
	Interval                   string `json:"interval"`
	MinimumSuccesses           int    `json:"minimum_successes"`
	MaximumConsecutiveFailures int    `json:"maximum_consecutive_failures"`
}

type Stage struct {
	Observation            *ObservationPolicy `json:"observation,omitempty"`
	ID                     string             `json:"id"`
	Deployments            []string           `json:"deployments"`
	RequirePreviousHealthy bool               `json:"require_previous_healthy,omitempty"`
	Observe                string             `json:"observe,omitempty"`
}
type ApprovalPolicy struct {
	Required []string        `json:"required,omitempty"`
	Groups   []ApprovalGroup `json:"groups,omitempty"`
}
type ApprovalGroup struct {
	ID      string   `json:"id"`
	Minimum int      `json:"minimum"`
	Checks  []string `json:"checks"`
}

type Project struct {
	Rollout      *RolloutPolicy  `json:"rollout,omitempty"`
	Approval     *ApprovalPolicy `json:"approval,omitempty"`
	Deployments  []Destination   `json:"deployments,omitempty"`
	Version      int             `json:"schema_version"`
	ID           string          `json:"project_id"`
	CA           string          `json:"ca_id"`
	Compose      string          `json:"compose_file,omitempty"`
	FileTarget   string          `json:"file_target,omitempty"`
	Certificates []Certificate   `json:"certificates"`
	Targets      []Target        `json:"targets,omitempty"`
	Checks       []Check         `json:"checks,omitempty"`
}

type Certificate struct {
	ID     string   `json:"id"`
	Names  []string `json:"names"`
	Days   int      `json:"days,omitempty"`
	Client bool     `json:"client,omitempty"`
	ECDSA  bool     `json:"ecdsa,omitempty"`
}

type Target struct {
	ID          string `json:"id"`
	Service     string `json:"service"`
	Certificate string `json:"certificate"`
}

type Check struct {
	Deployment        string       `json:"deployment_id,omitempty"`
	ID                string       `json:"id"`
	Kind              string       `json:"kind"`
	Certificate       string       `json:"certificate"`
	Target            string       `json:"target,omitempty"`
	VerifierKey       string       `json:"verifier_key,omitempty"`
	Address           string       `json:"address,omitempty"`
	ServerName        *string      `json:"server_name,omitempty"`
	ClientCertificate *string      `json:"client_certificate,omitempty"`
	ClientTarget      string       `json:"client_target,omitempty"`
	ClientProbe       *ClientProbe `json:"client_probe,omitempty"`
	HealthPath        *string      `json:"health_path,omitempty"`
	Service           string       `json:"service,omitempty"`
	Port              int          `json:"port,omitempty"`
	Path              string       `json:"path,omitempty"`
}

type ClientProbe struct {
	Port int    `json:"port"`
	Path string `json:"path"`
}

type Destination struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Directory    string   `json:"directory,omitempty"`
	Certificates []string `json:"certificates,omitempty"`
	File         string   `json:"file,omitempty"`
	Bindings     []Target `json:"bindings,omitempty"`
}

type FileOutput struct {
	ID           string   `json:"id"`
	Directory    string   `json:"directory"`
	Certificates []string `json:"certificates"`
}

// Manifest returns the source schema for hashing and storage. In v7+ the
// top-level Compose path and service targets are derived from deployments.
func (p Project) Manifest() Project {
	if p.Version >= 7 {
		p.Compose = ""
		p.Targets = nil
	}
	return p
}

func (c Check) DeploymentID() string {
	if c.Deployment != "" {
		return c.Deployment
	}
	return "default"
}

func (cfg Project) DestinationChecks(id string) Project {
	cfg.Checks = slices.DeleteFunc(slices.Clone(cfg.Checks), func(c Check) bool { return c.DeploymentID() != id })
	return cfg
}

func (p Project) ForDeploymentGroup(services []string) Project {
	group := p
	group.Targets, group.Checks = nil, nil
	certificates := make(map[string]bool)
	for _, target := range p.Targets {
		if slices.Contains(services, target.Service) {
			group.Targets = append(group.Targets, target)
			certificates[target.Certificate] = true
		}
	}
	for _, check := range p.Checks {
		if certificates[check.Certificate] ||
			(check.ClientCertificate != nil && certificates[*check.ClientCertificate]) ||
			(check.Kind == "node" && slices.Contains(services, check.Service)) {
			group.Checks = append(group.Checks, check)
		}
	}
	return group
}

func (c Project) MTLSCertificates() []string {
	var ids []string
	for _, check := range c.Checks {
		if check.ClientTarget == "" {
			continue
		}
		for _, id := range []string{check.Certificate, *check.ClientCertificate} {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}
