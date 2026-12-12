package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
)

type managedDestination struct {
	ID           string          `json:"id"`
	Kind         string          `json:"kind"`
	Directory    string          `json:"directory,omitempty"`
	Certificates []string        `json:"certificates,omitempty"`
	File         string          `json:"file,omitempty"`
	Bindings     []managedTarget `json:"bindings,omitempty"`
}

type managedFileOutput struct {
	ID           string   `json:"id"`
	Directory    string   `json:"directory"`
	Certificates []string `json:"certificates"`
}

func (c managedCheck) deploymentID() string {
	if c.Deployment != "" {
		return c.Deployment
	}
	return "default"
}

func prepareV7(config managedProject, path, ca string) (managedProjectInput, error) {
	var empty managedProjectInput
	if len(config.Deployments) == 0 || config.Compose != "" || config.FileTarget != "" || config.Targets != nil {
		return empty, managedManifestIssue("deployments", "", fmt.Errorf("schema 7 requires deployments in place of top-level targets"))
	}
	dir, err := resolvedPath(filepath.Dir(path))
	if err != nil {
		return empty, err
	}
	data, err := json.Marshal(config)
	if err != nil {
		return empty, err
	}
	normalized := config
	normalized.Deployments = nil
	normalized.Version = 6
	known := make(map[string]bool)
	for _, cert := range config.Certificates {
		known[cert.ID] = true
	}
	scopes := make(map[string]map[string]bool)
	var outputs []managedFileOutput
	var composeID string
	for _, dest := range config.Deployments {
		invalid := func(message string) error {
			return managedManifestIssue("deployments", dest.ID, fmt.Errorf("deployment %q: %s", dest.ID, message))
		}
		if !managedID.MatchString(dest.ID) || scopes[dest.ID] != nil {
			return empty, invalid("invalid or duplicate ID")
		}
		scope := make(map[string]bool)
		scopes[dest.ID] = scope
		switch dest.Kind {
		case "file":
			if !filepath.IsLocal(dest.Directory) || filepath.Clean(dest.Directory) == "." || len(dest.Certificates) == 0 || dest.File != "" || dest.Bindings != nil {
				return empty, invalid("expected a local directory and certificates")
			}
			for _, id := range dest.Certificates {
				if !known[id] || scope[id] {
					return empty, invalid("unknown or duplicate certificate")
				}
				scope[id] = true
			}
			target := filepath.Join(dir, dest.Directory)
			for _, other := range outputs {
				if pathInside(target, other.Directory) || pathInside(other.Directory, target) || samePath(target, other.Directory) {
					return empty, invalid("overlapping output directories")
				}
			}
			outputs = append(outputs, managedFileOutput{dest.ID, target, dest.Certificates})
		case "compose":
			if composeID != "" || dest.File == "" || len(dest.Bindings) == 0 || dest.Directory != "" || dest.Certificates != nil {
				return empty, invalid("expected one Compose file and service bindings per project")
			}
			composeID = dest.ID
			normalized.Compose = dest.File
			for _, binding := range dest.Bindings {
				if binding.ID == "" {
					binding.ID = binding.Service
				}
				normalized.Targets = append(normalized.Targets, binding)
				scope[binding.Certificate] = true
			}
		default:
			return empty, invalid("unknown kind")
		}
	}
	tlsByScope := make(map[string]bool)
	for _, check := range config.Checks {
		scope := scopes[check.Deployment]
		if !scope[check.Certificate] || (check.ClientCertificate != nil && !scope[*check.ClientCertificate]) || ((check.Target != "" || check.Kind == "node" || check.ClientTarget != "") && check.Deployment != composeID) || (check.Kind == "host" && check.Deployment == composeID) {
			return empty, managedManifestIssue("checks.deployment_id", check.ID, fmt.Errorf("check %q is outside its deployment", check.ID))
		}
		if check.Kind == "tls" {
			tlsByScope[check.Deployment+"/"+check.Certificate] = true
		}
	}
	for _, check := range config.Checks {
		if (check.Kind == "host" || check.Kind == "node") && !tlsByScope[check.Deployment+"/"+check.Certificate] {
			return empty, managedManifestIssue("checks.deployment_id", check.ID, fmt.Errorf("check requires TLS in the same deployment"))
		}
	}
	normalized.Checks = slices.Clone(config.Checks)
	for i := range normalized.Checks {
		normalized.Checks[i].Deployment = ""
	}
	input, err := prepareManagedProject(normalized, path, ca)
	if err != nil {
		return empty, err
	}
	input.config.Version = 7
	input.config.Checks = config.Checks
	input.config.Deployments = config.Deployments
	input.outputs = outputs
	input.composeID = composeID
	input.digest = fingerprint(data)
	return input, nil
}

func (input managedProjectInput) fileOutputs() []managedFileOutput {
	if input.fileDir != "" {
		return []managedFileOutput{{ID: "default", Directory: input.fileDir}}
	}
	return input.outputs
}
func (d managedDeployment) fileOutputs() []managedFileOutput {
	if d.FileDirectory != "" {
		return []managedFileOutput{{ID: "default", Directory: d.FileDirectory}}
	}
	return d.Outputs
}

func (s managedStore) checkOutputs(input managedProjectInput, previous *managedDeployment) error {
	legacyDir := input.fileDir
	if previous != nil && previous.FileDirectory != "" && input.config.Version == 7 {
		for _, out := range input.outputs {
			if samePath(out.Directory, previous.FileDirectory) {
				legacyDir = out.Directory
			}
		}
	}
	if err := s.checkManagedFileTarget(legacyDir, previous); err != nil {
		return err
	}
	for _, out := range input.outputs {
		if err := s.checkManagedFileTarget(out.Directory, nil); err != nil {
			return err
		}
	}
	if previous != nil {
		for _, out := range previous.Outputs {
			if !slices.ContainsFunc(input.outputs, func(next managedFileOutput) bool { return next.ID == out.ID && samePath(out.Directory, next.Directory) }) {
				return fmt.Errorf("unregister before removing or moving file deployment %q", out.ID)
			}
		}
	}
	return nil
}

// Each consumer receives only its declared subset of the shared generation.
func fileView(d *managedDeployment, out managedFileOutput) *managedDeployment {
	if d == nil {
		return nil
	}
	if d.FileDirectory != "" {
		if !samePath(d.FileDirectory, out.Directory) {
			return nil
		}
		return d
	}
	for _, prior := range d.Outputs {
		if prior.ID != out.ID || !samePath(out.Directory, prior.Directory) {
			continue
		}
		view := &managedDeployment{FileDirectory: prior.Directory, Artifact: d.Artifact, Issuer: d.Issuer, ProjectDigest: d.ProjectDigest, Leaves: map[string]string{}, CertificateArtifacts: map[string]string{}}
		for _, id := range prior.Certificates {
			view.Leaves[id] = d.Leaves[id]
			view.CertificateArtifacts[id] = d.certificateArtifact(id)
		}
		return view
	}
	return nil
}

func (s managedStore) publishOutputs(p *managedPlan, target *managedDeployment, phase string, final bool) error {
	for _, out := range p.Deployment.fileOutputs() {
		scoped := *p
		scoped.Deployment = fileView(p.Deployment, out)
		publish := s.stageFileManifest
		if final {
			publish = s.finalizeFileManifest
		}
		if err := publish(&scoped, fileView(target, out), phase); err != nil {
			return fmt.Errorf("deployment %q: %w", out.ID, err)
		}
	}
	return nil
}
