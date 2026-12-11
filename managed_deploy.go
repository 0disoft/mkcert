package main

import (
	"context"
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
)

const managedMount = "/run/mkcert"

func (s managedStore) artifact(id string) string {
	return filepath.Join(s.dir, "deployments", id)
}

func (s managedStore) certificateOutput(artifact, certificate string) certificateOutput {
	dir := filepath.Join(s.artifact(artifact), "certificates", certificate)
	return certificateOutput{format: formatPEMPair, file: filepath.Join(dir, "tls.crt"), keyFile: filepath.Join(dir, "tls.key")}
}

func (s managedStore) saveArtifactManifest(artifact string, config managedProject) error {
	return writeCAState(filepath.Join(s.artifact(artifact), "project.json"), &config)
}

func copyManagedPEM(source []string, dest certificateOutput) error {
	var outputs []outputFile
	for i, path := range dest.paths() {
		data, err := readManagedFile(source[i])
		if err != nil {
			return err
		}
		mode := os.FileMode(0600)
		if i == 0 {
			mode = 0644
		}
		outputs = append(outputs, outputFile{path: path, data: data, mode: mode})
	}
	if err := os.MkdirAll(filepath.Dir(dest.file), 0700); err != nil {
		return err
	}
	return writePEMPair(outputs, false)
}

func (s managedStore) stageDeployment(p *managedPlan, input managedProjectInput, ca *x509.Certificate) (*managedDeployment, error) {
	artifact := newOperationID()
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(s.artifact(artifact))
		}
	}()
	d := &managedDeployment{
		Artifact: artifact, Issuer: p.Current, ProjectDigest: p.Digest, Leaves: make(map[string]string),
		ComposeFile: p.ComposeFile, ComposeName: p.ComposeName, ComposeDigest: p.ComposeDigest,
	}
	signer := &mkcert{CAROOT: s.keyDir(p.Current), caCert: ca}
	key, err := signer.loadCAKey()
	if err != nil {
		return nil, err
	}
	mtls := input.config.mtlsCertificates()
	trustRoots := applicationTrustRoots(p.Current, p.OldCA)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, spec := range input.config.Certificates {
		template, _, err := leafTemplate(spec.Names, spec.Client)
		if err != nil {
			return nil, err
		}
		if err := setLeafValidity(template, ca, time.Now(), spec.Days); err != nil {
			return nil, err
		}
		output := s.certificateOutput(artifact, spec.ID)
		if previous := p.Previous; previous != nil && previous.Issuer == p.Current && previous.Leaves[spec.ID] != "" {
			prior := s.certificateOutput(previous.certificateArtifact(spec.ID), spec.ID)
			pair, reason, err := readPEMPair(prior.paths())
			if err != nil || reason != "" || fingerprint(pair.Leaf.Raw) != previous.Leaves[spec.ID] {
				return nil, fmt.Errorf("previous artifact for %q changed or is unavailable", spec.ID)
			}
			if certificateReuseReason(pair.Leaf, template, ca, roots, spec.Days, spec.ECDSA) == "valid_pair" {
				_, bundleErr := os.Lstat(filepath.Join(filepath.Dir(prior.file), "ca.pem"))
				reuseDir := errors.Is(bundleErr, os.ErrNotExist)
				if slices.Contains(mtls, spec.ID) {
					reuseDir = bundleErr == nil && slices.Equal(previous.TrustRoots, trustRoots)
				}
				if p.Parallel != 0 && previous.Converged && d.ComposeFile != "" && reuseDir {
					if d.CertificateArtifacts == nil {
						d.CertificateArtifacts = make(map[string]string)
					}
					d.CertificateArtifacts[spec.ID] = previous.certificateArtifact(spec.ID)
				} else if err := copyManagedPEM(prior.paths(), output); err != nil {
					return nil, err
				}
				d.Leaves[spec.ID] = previous.Leaves[spec.ID]
				continue
			}
		}
		files, err := signedCertificateFiles(output, template, ca, key, spec.ECDSA)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(output.file), 0700); err != nil {
			return nil, err
		}
		if err := writePEMPair(files, false); err != nil {
			return nil, err
		}
		if err := addDeploymentLeafPin(d.Leaves, spec.ID, files[0].data); err != nil {
			return nil, err
		}
	}
	if err := s.writeApplicationTrust(d, input.config, p.Current, p.OldCA); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.artifact(artifact), 0700); err != nil {
		return nil, err
	}
	if err := s.saveArtifactManifest(artifact, input.config); err != nil {
		return nil, err
	}
	if d.ComposeFile != "" {
		services, err := s.writeComposeOverride(*d, input.config.Targets)
		if err != nil {
			return nil, err
		}
		d.Services = services
		if err := s.initializeArtifactOrigin(artifact); err != nil {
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

func (s managedStore) writeComposeOverride(d managedDeployment, targets []managedTarget) ([]string, error) {
	overrides := make(map[string]managedComposeService, len(targets))
	var names []string
	for _, target := range targets {
		pair := s.certificateOutput(d.certificateArtifact(target.Certificate), target.Certificate)
		volume := managedComposeVolume{
			Type: "bind", Source: strings.ReplaceAll(filepath.Dir(pair.file), "$", "$$"), Target: managedMount, ReadOnly: true,
		}
		overrides[target.Service] = managedComposeService{Volumes: []managedComposeVolume{volume}}
		names = append(names, target.Service)
	}
	data := struct {
		Services map[string]managedComposeService `json:"services"`
	}{overrides}
	return names, writeCAState(filepath.Join(s.artifact(d.Artifact), "compose.json"), data)
}

func managedComposeConfig(ctx context.Context, run composeCommand, file, name string, timeout time.Duration) (projectCompose, composeConfiguration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	compose := projectCompose{file: file, name: name, run: run}
	data, err := compose.command(ctx, "config", "--format", "json")
	if err != nil {
		return compose, composeConfiguration{}, fmt.Errorf("read Compose project: %w", err)
	}
	var config composeConfiguration
	if err := json.Unmarshal(data, &config); err != nil {
		return compose, config, err
	}
	if !composeServiceName.MatchString(config.Name) || (name != "" && name != config.Name) {
		return compose, config, fmt.Errorf("Compose project name changed or is invalid")
	}
	compose.name, compose.revision = config.Name, fingerprint(data)
	return compose, config, nil
}

func validateManagedServices(input managedProjectInput, config composeConfiguration) *managedValidationError {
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

func (p managedPlan) checkedCompose(ctx context.Context, run composeCommand) (projectCompose, composeConfiguration, error) {
	if p.ComposeFile == "" {
		return projectCompose{}, composeConfiguration{}, nil
	}
	compose, config, err := managedComposeConfig(ctx, run, p.ComposeFile, p.ComposeName, p.Timeout)
	if err == nil && compose.revision != p.ComposeDigest {
		err = fmt.Errorf("resolved Compose configuration changed after planning")
	}
	return compose, config, err
}

func (s managedStore) applyDeploymentPlan(ctx context.Context, run composeCommand, p *managedPlan, input managedProjectInput, report *managedReport) error {
	ca, err := s.certificate(p.Current, true)
	if err != nil {
		return err
	}
	if p.Deployment == nil {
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
	if err := s.verifyArtifact(*d, input.config, ca); err != nil {
		return err
	}
	compose, config, err := p.checkedCompose(ctx, run)
	if err != nil {
		return err
	}
	if d.ComposeFile != "" {
		overlapReady := p.OverlapReady
		if err := s.applyOverlapTrust(ctx, compose, config, p, input.config, report); err != nil {
			return err
		}
		if !overlapReady && p.OverlapReady {
			if _, _, err := p.checkedCompose(ctx, run); err != nil {
				return err
			}
		}
		if err := s.applyComposeGroups(ctx, compose, config, p, input.config, ca, report); err != nil {
			return err
		}
	}
	if err := s.verifyManagedDeployment(ctx, compose, config, *d, input.config, ca, p.Timeout, report); err != nil {
		return err
	}
	_, _, err = p.checkedCompose(ctx, run)
	return err
}

func (s managedStore) verifyArtifact(d managedDeployment, config managedProject, ca *x509.Certificate) error {
	if len(config.Certificates) != len(d.Leaves) {
		return fmt.Errorf("artifact certificate list does not match the project")
	}
	for _, spec := range config.Certificates {
		output := s.certificateOutput(d.certificateArtifact(spec.ID), spec.ID)
		pair, reason, err := readPEMPair(output.paths())
		if err != nil || reason != "" || fingerprint(pair.Leaf.Raw) != d.Leaves[spec.ID] || pair.Leaf.CheckSignatureFrom(ca) != nil {
			return fmt.Errorf("artifact certificate %q changed or is unavailable", spec.ID)
		}
	}
	return s.verifyApplicationTrust(d, config)
}

func (s managedStore) convergeCompose(ctx context.Context, compose projectCompose, d managedDeployment, targets []managedTarget, services []string, timeout time.Duration) error {
	if err := s.recordComposeUse(ctx, d, timeout); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	original := compose.run
	compose.run = func(ctx context.Context, dir string, args ...string) ([]byte, error) {
		if len(args) < 4 {
			return nil, fmt.Errorf("invalid Compose command")
		}
		override := filepath.Join(s.artifact(d.Artifact), "compose.json")
		combined := append([]string{}, args[:4]...)
		combined = append(combined, "-f", override)
		return original(ctx, dir, append(combined, args[4:]...)...)
	}
	if err := s.checkComposeMounts(ctx, compose, d, targets); err != nil {
		return err
	}
	_, err := compose.command(ctx, append([]string{"up", "--detach", "--no-deps", "--wait"}, services...)...)
	return err
}

func (s managedStore) checkComposeMounts(ctx context.Context, compose projectCompose, d managedDeployment, targets []managedTarget) error {
	data, err := compose.command(ctx, "config", "--format", "json")
	if err != nil {
		return err
	}
	var rendered struct {
		Services map[string]managedComposeService
	}
	if err := json.Unmarshal(data, &rendered); err != nil {
		return err
	}
	for _, target := range targets {
		want := filepath.Dir(s.certificateOutput(d.certificateArtifact(target.Certificate), target.Certificate).file)
		found := false
		for _, volume := range rendered.Services[target.Service].Volumes {
			if volume.Type == "bind" && volume.Target == managedMount && volume.ReadOnly && samePath(volume.Source, want) {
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

func (s managedStore) verifyManagedDeployment(ctx context.Context, compose projectCompose, cfg composeConfiguration, d managedDeployment, input managedProject, ca *x509.Certificate, timeout time.Duration, report *managedReport) error {
	plan := projectPlan{dir: filepath.Dir(s.artifact(d.Artifact)), clients: make(map[string]certificateOutput)}
	endpoints := make(map[string]projectEndpointList)
	tlsChecks := make(map[string][]managedCheck)
	var nodes []nodeProbe
	clientPins := make(map[string]string)
	targets := make(map[string]managedTarget)
	for _, target := range input.Targets {
		targets[target.ID] = target
	}
	for _, check := range input.Checks {
		if check.Kind == "external_tls" {
			continue
		}
		if check.Kind == "tls" {
			tlsChecks[check.Certificate] = append(tlsChecks[check.Certificate], check)
			endpoints[check.Certificate] = append(endpoints[check.Certificate], projectEndpoint{
				Address: check.Address, ServerName: check.ServerName, ClientEntry: check.ClientCertificate, HealthPath: check.HealthPath,
			})
			if check.ClientTarget != "" {
				target := targets[check.ClientTarget]
				path, _ := projectHealthPath(check.ClientProbe.Path)
				nodes = append(nodes, nodeProbe{ID: check.ID, Entry: check.Certificate, Service: target.Service, Port: check.ClientProbe.Port, Path: path})
				clientPins[check.ID] = d.Leaves[target.Certificate]
			}
		} else {
			nodes = append(nodes, nodeProbe{ID: check.ID, Entry: check.Certificate, Service: check.Service, Port: check.Port, Path: check.Path})
		}
	}
	for _, spec := range input.Certificates {
		output := s.certificateOutput(d.certificateArtifact(spec.ID), spec.ID)
		list, err := prepareProjectTLSEndpoints(endpoints[spec.ID])
		if err != nil {
			return err
		}
		plan.pairs = append(plan.pairs, projectPair{id: spec.ID, output: output, endpoints: list})
		if spec.Client {
			plan.clients[spec.ID] = output
		}
	}
	m := &mkcert{verifyTLSTimeout: timeout, verifyMTLS: plan.hasMTLSEndpoints(), requireClientCert: plan.hasMTLSEndpoints()}
	tls, err := m.verifyDeployment(ctx, plan, projectPathPolicy{}, ca, d.Leaves, true)
	indices := make(map[string]int)
	for i := range tls.Results {
		row := &tls.Results[i]
		check := tlsChecks[row.ProjectID][indices[row.ProjectID]]
		indices[row.ProjectID]++
		row.CheckID, row.TargetID = check.ID, check.Target
	}
	report.TLS = tls
	if err != nil {
		return err
	}
	if len(nodes) > 0 {
		report.Node = newNodeProbeResults(nodes, d.Leaves)
		for i := range report.Node {
			report.Node[i].ExpectedClient = clientPins[report.Node[i].ID]
		}
		nodeCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return verifyNodeProbeResults(nodeCtx, compose, cfg, report.Node)
	}
	return nil
}

func (s managedStore) restoreManagedDeployment(ctx context.Context, run composeCommand, p managedPlan, report *managedReport) error {
	if p.Deployment == nil {
		return nil
	}
	compose, cfg, err := p.checkedCompose(ctx, run)
	if err != nil {
		return err
	}
	restoreCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	previous := p.rollbackDeployment()
	if previous == nil {
		if p.ComposeFile == "" {
			return nil
		}
		// A first deployment has no verified managed baseline. The base
		// configuration declares the services to restore.
		_, err = compose.command(restoreCtx, append([]string{"up", "--detach", "--no-deps", "--wait"}, p.Deployment.Services...)...)
		return err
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
	if p.ComposeFile != "" && (old.ComposeFile == "" || !reflect.DeepEqual(old.Services, p.Deployment.Services)) {
		if _, err := compose.command(restoreCtx, append([]string{"up", "--detach", "--no-deps", "--wait"}, p.Deployment.Services...)...); err != nil {
			return err
		}
	}
	if old.ComposeFile != "" {
		if p.ComposeFile == "" {
			return fmt.Errorf("restore the project's Compose configuration before rolling back its previous deployment")
		}
		if old.ComposeName != p.ComposeName {
			return fmt.Errorf("previous deployment belongs to a different Compose project")
		}
		if err := s.convergeCompose(ctx, compose, old, config.Targets, old.Services, p.Timeout); err != nil {
			return err
		}
	}
	return s.verifyManagedDeployment(ctx, compose, cfg, old, config, ca, p.Timeout, report)
}
