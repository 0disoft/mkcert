package app

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

func prepareV7(config managed.Project, path, ca string) (managedProjectInput, error) {
	var empty managedProjectInput
	if len(config.Deployments) == 0 || config.Compose != "" || config.FileTarget != "" || config.Targets != nil {
		return empty, managedManifestIssue("deployments", "", fmt.Errorf("schema 7 requires deployments in place of top-level targets"))
	}
	dir, err := fileio.ResolvedPath(filepath.Dir(path))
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
	var outputs []managed.FileOutput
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
				if fileio.PathInside(target, other.Directory) || fileio.PathInside(other.Directory, target) || fileio.SamePath(target, other.Directory) {
					return empty, invalid("overlapping output directories")
				}
			}
			outputs = append(outputs, managed.FileOutput{ID: dest.ID, Directory: target, Certificates: dest.Certificates})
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
	input.digest = certificate.Fingerprint(data)
	return input, nil
}

func (input managedProjectInput) fileOutputs() []managed.FileOutput {
	if input.fileDir != "" {
		return []managed.FileOutput{{ID: "default", Directory: input.fileDir}}
	}
	return input.outputs
}

func (s managedStore) checkOutputs(input managedProjectInput, previous *managed.Deployment) error {
	legacyDir := input.fileDir
	if previous != nil && previous.FileDirectory != "" && input.config.Version == 7 {
		for _, out := range input.outputs {
			if fileio.SamePath(out.Directory, previous.FileDirectory) {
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
			if !slices.ContainsFunc(input.outputs, func(next managed.FileOutput) bool {
				return next.ID == out.ID && fileio.SamePath(out.Directory, next.Directory)
			}) {
				return fmt.Errorf("unregister before removing or moving file deployment %q", out.ID)
			}
		}
	}
	return nil
}

// Each consumer receives only its declared subset of the shared generation.
func fileView(d *managed.Deployment, out managed.FileOutput) *managed.Deployment {
	if d == nil {
		return nil
	}
	if d.FileDirectory != "" {
		if !fileio.SamePath(d.FileDirectory, out.Directory) {
			return nil
		}
		return d
	}
	for _, prior := range d.Outputs {
		if prior.ID != out.ID || !fileio.SamePath(out.Directory, prior.Directory) {
			continue
		}
		view := &managed.Deployment{FileDirectory: prior.Directory, Artifact: d.Artifact, Issuer: d.Issuer, ProjectDigest: d.ProjectDigest, Leaves: map[string]string{}, CertificateArtifacts: map[string]string{}}
		for _, id := range prior.Certificates {
			view.Leaves[id] = d.Leaves[id]
			view.CertificateArtifacts[id] = d.CertificateArtifact(id)
		}
		return view
	}
	return nil
}

func (s managedStore) publishOutputs(p *managedPlan, target *managed.Deployment, phase string, final bool) error {
	for _, out := range p.Deployment.FileOutputs() {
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
