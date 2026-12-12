package app

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

const managedMount = "/run/mkcert"

func (s managedStore) artifact(id string) string {
	return filepath.Join(s.dir, "deployments", id)
}

func (s managedStore) certificateOutput(artifact, certificate string) certificateOutput {
	dir := filepath.Join(s.artifact(artifact), "certificates", certificate)
	return certificateOutput{format: formatPEMPair, file: filepath.Join(dir, "tls.crt"), keyFile: filepath.Join(dir, "tls.key")}
}

func (s managedStore) saveArtifactManifest(artifact string, config managed.Project) error {
	return writeCAState(filepath.Join(s.artifact(artifact), "project.json"), config.Manifest())
}

func copyManagedPEM(source []string, dest certificateOutput) error {
	var outputs []fileio.Output
	for i, path := range dest.paths() {
		data, err := readManagedFile(source[i])
		if err != nil {
			return err
		}
		mode := os.FileMode(0600)
		if i == 0 {
			mode = 0644
		}
		outputs = append(outputs, fileio.Output{Path: path, Data: data, Mode: mode})
	}
	if err := os.MkdirAll(filepath.Dir(dest.file), 0700); err != nil {
		return err
	}
	return fileio.WritePEMPair(outputs, false)
}

func (s managedStore) stageDeployment(p *managedPlan, input managedProjectInput, ca *x509.Certificate) (*managed.Deployment, error) {
	decisions, err := s.prepareManagedIssuance(p, input.config, ca, time.Now())
	if err != nil {
		return nil, err
	}
	artifact := newOperationID()
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(s.artifact(artifact))
		}
	}()
	d := &managed.Deployment{
		Artifact: artifact, Issuer: p.Current, ProjectDigest: p.Digest, Leaves: make(map[string]string),
		ComposeFile: p.ComposeFile, ComposeName: p.ComposeName, ComposeDigest: p.ComposeDigest,
		FileDirectory: input.fileDir, Outputs: input.outputs, ComposeID: input.composeID,
	}
	var key crypto.Signer
	mtls := input.config.MTLSCertificates()
	overlap := p.OldCA
	if p.SingleTrust {
		overlap = ""
	}
	trustRoots := applicationTrustRoots(p.Current, overlap)
	for _, decision := range decisions {
		spec := decision.spec
		output := s.certificateOutput(artifact, spec.ID)
		if decision.action == "reuse" {
			previous := p.Previous
			if p.reusesDirectory(decision, mtls, trustRoots) {
				if d.CertificateArtifacts == nil {
					d.CertificateArtifacts = make(map[string]string)
				}
				d.CertificateArtifacts[spec.ID] = previous.CertificateArtifact(spec.ID)
			} else if err := copyManagedPEM(decision.prior.paths(), output); err != nil {
				return nil, err
			}
			d.Leaves[spec.ID] = decision.pin
			continue
		}
		if key == nil {
			signer := &mkcert{CAROOT: s.keyDir(p.Current), caCert: ca}
			key, err = signer.loadCAKey()
			if err != nil {
				return nil, err
			}
		}
		files, err := signedCertificateFiles(output, decision.certificate, ca, key, spec.ECDSA)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(output.file), 0700); err != nil {
			return nil, err
		}
		if err := fileio.WritePEMPair(files, false); err != nil {
			return nil, err
		}
		if err := addDeploymentLeafPin(d.Leaves, spec.ID, files[0].Data); err != nil {
			return nil, err
		}
	}
	if err := s.writeApplicationTrust(d, input.config, p.Current, overlap); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.artifact(artifact), 0700); err != nil {
		return nil, err
	}
	if err := s.saveArtifactManifest(artifact, input.config); err != nil {
		return nil, err
	}
	if d.ComposeFile != "" {
		if err := s.stageComposeArtifact(d, input.config.Targets); err != nil {
			return nil, err
		}
	}
	complete = true
	return d, nil
}

type managedComposeService struct {
	Volumes []managedComposeVolume `json:"volumes"`
}

type managedComposeVolume struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

func (s managedStore) stageComposeArtifact(d *managed.Deployment, targets []managed.Target) error {
	overrides := make(map[string]managedComposeService, len(targets))
	var names []string
	for _, target := range targets {
		pair := s.certificateOutput(d.CertificateArtifact(target.Certificate), target.Certificate)
		volume := managedComposeVolume{
			Type: "bind", Source: strings.ReplaceAll(filepath.Dir(pair.file), "$", "$$"), Target: managedMount, ReadOnly: true,
		}
		overrides[target.Service] = managedComposeService{Volumes: []managedComposeVolume{volume}}
		names = append(names, target.Service)
	}
	data := struct {
		Services map[string]managedComposeService `json:"services"`
	}{overrides}
	if err := writeCAState(filepath.Join(s.artifact(d.Artifact), "compose.json"), data); err != nil {
		return err
	}
	d.Services = names
	return s.initializeArtifactOrigin(d.Artifact)
}

func managedComposeConfig(ctx context.Context, run composeCommand, file, name string, timeout time.Duration) (projectCompose, managed.ComposeConfiguration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	compose := projectCompose{file: file, name: name, run: run}
	data, err := compose.command(ctx, "config", "--format", "json")
	if err != nil {
		return compose, managed.ComposeConfiguration{}, fmt.Errorf("read Compose project: %w", err)
	}
	var config managed.ComposeConfiguration
	if err := json.Unmarshal(data, &config); err != nil {
		return compose, config, err
	}
	if !composeServiceName.MatchString(config.Name) || (name != "" && name != config.Name) {
		return compose, config, fmt.Errorf("Compose project name changed or is invalid")
	}
	compose.name, compose.revision = config.Name, certificate.Fingerprint(data)
	return compose, config, nil
}

func validateManagedServices(input managedProjectInput, config managed.ComposeConfiguration) *managedValidationError {
	for _, target := range input.config.Targets {
		if _, ok := config.Services[target.Service]; !ok {
			return &managedValidationError{reason: "unknown_compose_service", field: "targets.service", resourceID: target.ID,
				err: fmt.Errorf("Compose target %q refers to unknown service %q", target.ID, target.Service)}
		}
	}
	for _, check := range input.config.Checks {
		if check.Kind == "node" {
			if _, ok := config.Services[check.Service]; !ok {
				return &managedValidationError{reason: "unknown_compose_service", field: "checks.service", resourceID: check.ID,
					err: fmt.Errorf("Node check %q refers to unknown service %q", check.ID, check.Service)}
			}
		}
	}
	return nil
}

func (p managedPlan) checkedCompose(ctx context.Context, run composeCommand) (projectCompose, managed.ComposeConfiguration, error) {
	if p.ComposeFile == "" {
		return projectCompose{}, managed.ComposeConfiguration{}, nil
	}
	compose, config, err := managedComposeConfig(ctx, run, p.ComposeFile, p.ComposeName, p.Timeout)
	if err == nil && compose.revision != p.ComposeDigest {
		err = fmt.Errorf("resolved Compose configuration changed after planning")
	}
	return compose, config, err
}

func (s managedStore) applyDeploymentPlan(ctx context.Context, compose projectCompose, config managed.ComposeConfiguration, p *managedPlan, input managedProjectInput, report *managedReport) error {
	ca, err := s.deploymentCA(p.Current)
	if err != nil {
		return err
	}
	if p.Deployment == nil {
		for _, out := range input.fileOutputs() {
			if err := s.updateFileManifest(out.Directory, p.Project, true, nil); err != nil {
				return err
			}
		}
		p.Deployment, err = s.stageDeployment(p, input, ca)
		if err != nil {
			return err
		}
		p.Phase = "staged"
		if err := s.savePlan(p); err != nil {
			return err
		}
	}
	d := p.Deployment
	if !fileio.SamePath(d.FileDirectory, input.fileDir) || !reflect.DeepEqual(d.Outputs, input.outputs) {
		return fmt.Errorf("file_target changed after staging")
	}
	if err := s.verifyArtifact(*d, input.config, ca); err != nil {
		return err
	}
	checks, err := prepareManagedVerification(input.config)
	if err != nil {
		return err
	}
	if p.Phase == managedAwaitingExternal || p.Rollout != nil {
		// The candidate is already in use. Recheck it before approval.
		return s.verifyDeploymentCandidate(ctx, compose, config, p, checks, ca, report)
	}
	needsOverlap := d.ComposeFile != "" && p.needsOverlapTrust(input.config)
	if len(d.FileOutputs()) != 0 && !needsOverlap {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.publishOutputs(p, d, "staged", false); err != nil {
			return err
		}
	}
	if d.ComposeFile != "" {
		if needsOverlap {
			if _, _, err := p.checkedCompose(ctx, compose.run); err != nil {
				return err
			}
			if err := s.applyOverlapTrust(ctx, compose, config, p, input.config, checks, report); err != nil {
				return err
			}
			if err := s.publishOutputs(p, d, "staged", false); err != nil {
				return err
			}
			if _, _, err := p.checkedCompose(ctx, compose.run); err != nil {
				return err
			}
		}
		if err := s.planComposeGroups(ctx, compose, p, input.config, config); err != nil {
			return err
		}
		// A selective plan with all groups ready performs no Compose mutation.
		// Plans that will change services still check the base again after staging.
		if !needsOverlap && (!p.Grouped || slices.ContainsFunc(p.Groups, func(group managedDeployGroup) bool {
			return group.Phase != "verified"
		})) {
			if _, _, err := p.checkedCompose(ctx, compose.run); err != nil {
				return err
			}
		}
		if err := s.applyComposeGroups(ctx, compose, config, p, input.config, checks, ca, report); err != nil {
			return err
		}
	}
	return s.verifyDeploymentCandidate(ctx, compose, config, p, checks, ca, report)
}

func (s managedStore) verifyDeploymentCandidate(ctx context.Context, compose projectCompose, config managed.ComposeConfiguration, p *managedPlan, checks managedVerification, ca *x509.Certificate, report *managedReport) error {
	if err := s.verifyManagedChecks(ctx, compose, config, *p.Deployment, checks, ca, p.Timeout, report); err != nil {
		return err
	}
	if p.Deployment.FileDirectory != "" {
		return ctx.Err()
	}
	_, _, err := p.checkedCompose(ctx, compose.run)
	return err
}

func (s managedStore) verifyArtifact(d managed.Deployment, config managed.Project, ca *x509.Certificate) error {
	if len(config.Certificates) != len(d.Leaves) {
		return fmt.Errorf("artifact certificate list does not match the project")
	}
	for _, spec := range config.Certificates {
		output := s.certificateOutput(d.CertificateArtifact(spec.ID), spec.ID)
		pair, reason, err := readPEMPair(output.paths())
		if err != nil || reason != "" || certificate.Fingerprint(pair.Leaf.Raw) != d.Leaves[spec.ID] || pair.Leaf.CheckSignatureFrom(ca) != nil {
			return fmt.Errorf("artifact certificate %q changed or is unavailable", spec.ID)
		}
	}
	return s.verifyApplicationTrust(d, config)
}

func (s managedStore) convergeCompose(ctx context.Context, compose projectCompose, d managed.Deployment, targets []managed.Target, services []string, timeout time.Duration) error {
	if err := s.recordComposeUse(ctx, d, timeout); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	compose = s.withDeploymentOverride(compose, d)
	mounts, err := compose.renderedManagedMounts(ctx)
	if err != nil {
		return err
	}
	if err := s.validateComposeMounts(d, targets, mounts); err != nil {
		return err
	}
	return compose.startManagedServices(ctx, services)
}

func (s managedStore) withDeploymentOverride(compose projectCompose, d managed.Deployment) projectCompose {
	compose.overrideFile = filepath.Join(s.artifact(d.Artifact), "compose.json")
	return compose
}

func (compose projectCompose) startManagedServices(ctx context.Context, services []string) error {
	_, err := compose.command(ctx, append([]string{"up", "--detach", "--no-deps", "--wait"}, services...)...)
	return err
}

func (compose projectCompose) renderedManagedMounts(ctx context.Context) (map[string]managedComposeService, error) {
	data, err := compose.command(ctx, "config", "--format", "json")
	if err != nil {
		return nil, err
	}
	var rendered struct {
		Services map[string]managedComposeService
	}
	if err := json.Unmarshal(data, &rendered); err != nil {
		return nil, err
	}
	return rendered.Services, nil
}

func (s managedStore) validateComposeMounts(d managed.Deployment, targets []managed.Target, mounts map[string]managedComposeService) error {
	for _, target := range targets {
		want := filepath.Dir(s.certificateOutput(d.CertificateArtifact(target.Certificate), target.Certificate).file)
		found := false
		for _, volume := range mounts[target.Service].Volumes {
			if volume.Type == "bind" && volume.Target == managedMount && volume.ReadOnly && fileio.SamePath(volume.Source, want) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("resolved Compose configuration does not bind the staged generation for service %q", target.Service)
		}
	}
	return nil
}

func (s managedStore) restoreManagedDeployment(ctx context.Context, run composeCommand, p *managedPlan, deployment string, report *managedReport) error {
	if p.Deployment == nil {
		return nil
	}
	compose, cfg, err := p.checkedCompose(ctx, run)
	if err != nil {
		return err
	}
	restoreCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	if len(p.Deployment.FileOutputs()) != 0 && ctx.Err() != nil {
		return ctx.Err()
	}
	previous := p.rollbackDeployment()
	if previous == nil {
		if err := s.publishOutputs(p, nil, "reverting", false); err != nil {
			return err
		}
		if p.ComposeFile == "" {
			return nil
		}
		// A first deployment has no verified managed baseline. The base
		// configuration declares the services to restore.
		return compose.startManagedServices(restoreCtx, p.Deployment.Services)
	}
	old := *previous
	config, err := s.deploymentManifest(old)
	if err != nil {
		return err
	}
	ca, err := s.certificate(old.Issuer, false)
	if err != nil {
		return err
	}
	if err := s.verifyArtifact(old, config, ca); err != nil {
		return err
	}
	if len(p.Deployment.FileOutputs()) != 0 {
		if err := s.publishOutputs(p, previous, "reverting", false); err != nil {
			return err
		}
	}
	if p.ComposeFile != "" && (old.ComposeFile == "" || !reflect.DeepEqual(old.Services, p.Deployment.Services)) {
		if err := compose.startManagedServices(restoreCtx, p.Deployment.Services); err != nil {
			return err
		}
	}
	if old.ComposeFile != "" {
		if p.ComposeFile == "" {
			baseline := managedPlan{
				ComposeFile: old.ComposeFile, ComposeName: old.ComposeName, ComposeDigest: old.ComposeDigest, Timeout: p.Timeout,
			}
			compose, cfg, err = baseline.checkedCompose(ctx, run)
			if err != nil {
				return err
			}
		}
		if old.ComposeName != compose.name {
			return fmt.Errorf("previous deployment belongs to a different Compose project")
		}
		if err := s.convergeCompose(ctx, compose, old, config.Targets, old.Services, p.Timeout); err != nil {
			return err
		}
	}
	if deployment != "" {
		if config.Version == 6 {
			deployment = "default"
		}
		config = config.DestinationChecks(deployment)
	}
	return s.verifyManagedDeployment(ctx, compose, cfg, old, config, ca, p.Timeout, report)
}

func (p managedPlan) reusesDirectory(decision managedIssuanceDecision, mtls, trustRoots []string) bool {
	spec := decision.spec
	previous := p.Previous
	_, bundleErr := os.Lstat(filepath.Join(filepath.Dir(decision.prior.file), "ca.pem"))
	reuseDir := errors.Is(bundleErr, os.ErrNotExist)
	if slices.Contains(mtls, spec.ID) {
		reuseDir = bundleErr == nil && slices.Equal(previous.TrustRoots, trustRoots)
	}
	return p.Parallel != 0 && previous.Converged && p.ComposeFile != "" && reuseDir
}
