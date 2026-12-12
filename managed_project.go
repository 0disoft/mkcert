package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

const managedProjectSchema = 6

type managedProject struct {
	Deployments  []managedDestination `json:"deployments,omitempty"`
	Version      int                  `json:"schema_version"`
	ID           string               `json:"project_id"`
	CA           string               `json:"ca_id"`
	Compose      string               `json:"compose_file,omitempty"`
	FileTarget   string               `json:"file_target,omitempty"`
	Certificates []managedCertificate `json:"certificates"`
	Targets      []managedTarget      `json:"targets,omitempty"`
	Checks       []managedCheck       `json:"checks,omitempty"`
}

type managedCertificate struct {
	ID     string   `json:"id"`
	Names  []string `json:"names"`
	Days   int      `json:"days,omitempty"`
	Client bool     `json:"client,omitempty"`
	ECDSA  bool     `json:"ecdsa,omitempty"`
}

type managedTarget struct {
	ID          string `json:"id"`
	Service     string `json:"service"`
	Certificate string `json:"certificate"`
}

type managedCheck struct {
	Deployment        string              `json:"deployment_id,omitempty"`
	ID                string              `json:"id"`
	Kind              string              `json:"kind"`
	Certificate       string              `json:"certificate"`
	Target            string              `json:"target,omitempty"`
	VerifierKey       string              `json:"verifier_key,omitempty"`
	Address           string              `json:"address,omitempty"`
	ServerName        *string             `json:"server_name,omitempty"`
	ClientCertificate *string             `json:"client_certificate,omitempty"`
	ClientTarget      string              `json:"client_target,omitempty"`
	ClientProbe       *managedClientProbe `json:"client_probe,omitempty"`
	HealthPath        *string             `json:"health_path,omitempty"`
	Service           string              `json:"service,omitempty"`
	Port              int                 `json:"port,omitempty"`
	Path              string              `json:"path,omitempty"`
}

type managedClientProbe struct {
	Port int    `json:"port"`
	Path string `json:"path"`
}

type managedProjectInput struct {
	outputs     []managedFileOutput
	composeID   string
	config      managedProject
	digest      string
	composeFile string
	fileDir     string
}

func loadManagedProject(path, caID string) (managedProjectInput, error) {
	var config managedProject
	if err := readCAState(path, &config); err != nil {
		return managedProjectInput{}, err
	}
	if caID == "" {
		caID = config.CA
	}
	input, err := prepareManagedProject(config, path, caID)
	if err == nil {
		for _, output := range input.outputs {
			if err := checkFileDirectory(output.Directory); err != nil {
				return managedProjectInput{}, managedManifestIssue("deployments.directory", output.ID, err)
			}
		}
	}
	if err == nil && input.fileDir != "" {
		if fileErr := checkFileDirectory(input.fileDir); fileErr != nil {
			return managedProjectInput{}, managedManifestIssue("file_target", "", fileErr)
		}
	}
	return input, err
}

func prepareManagedProject(config managedProject, path, caID string) (managedProjectInput, error) {
	if config.Version == 7 {
		return prepareV7(config, path, caID)
	}
	for _, check := range config.Checks {
		if check.Deployment != "" {
			return managedProjectInput{}, managedManifestIssue("checks.deployment_id", check.ID, fmt.Errorf("deployment_id requires schema_version 7"))
		}
	}
	if config.Deployments != nil {
		return managedProjectInput{}, managedManifestIssue("deployments", "", fmt.Errorf("deployments requires schema_version 7"))
	}
	var invalidField string
	switch {
	case config.Version != managedProjectSchema:
		invalidField = "schema_version"
	case !managedID.MatchString(config.ID):
		invalidField = "project_id"
	case config.CA != caID || !managedID.MatchString(caID):
		invalidField = "ca_id"
	case len(config.Certificates) == 0:
		invalidField = "certificates"
	}
	if invalidField != "" {
		return managedProjectInput{}, managedManifestIssue(invalidField, "", fmt.Errorf("project requires schema_version 6, a project ID, matching ca_id and certificates"))
	}
	var compose string
	if config.Compose != "" {
		dir, err := resolvedPath(filepath.Dir(path))
		if err != nil {
			return managedProjectInput{}, managedManifestIssue("compose_file", "", err)
		}
		candidate, err := projectOutputPath(dir, config.Compose)
		if err != nil {
			return managedProjectInput{}, managedManifestIssue("compose_file", "", err)
		}
		compose, err = resolvedPath(candidate)
		if err != nil || !pathInside(dir, compose) {
			return managedProjectInput{}, managedManifestIssue("compose_file", "", fmt.Errorf("compose_file must stay within the project directory"))
		}
	}
	var fileDir string
	if config.FileTarget != "" {
		if compose != "" {
			return managedProjectInput{}, managedManifestIssue("file_target", "", fmt.Errorf("file_target and compose_file are mutually exclusive"))
		}
		dir, err := resolvedPath(filepath.Dir(path))
		if err != nil {
			return managedProjectInput{}, managedManifestIssue("file_target", "", err)
		}
		if !filepath.IsLocal(config.FileTarget) || filepath.Clean(config.FileTarget) == "." {
			return managedProjectInput{}, managedManifestIssue("file_target", "", fmt.Errorf("file_target must be a directory inside the project"))
		}
		fileDir = filepath.Join(dir, config.FileTarget)
	}
	specs := make(map[string]managedCertificate, len(config.Certificates))
	for _, cert := range config.Certificates {
		if !managedID.MatchString(cert.ID) || specs[cert.ID].ID != "" || len(cert.Names) == 0 || cert.Days < 0 || cert.Days > maxLeafDays {
			return managedProjectInput{}, managedManifestIssue("certificates", cert.ID, fmt.Errorf("invalid or duplicate certificate %q", cert.ID))
		}
		if _, _, err := leafTemplate(cert.Names, cert.Client); err != nil {
			return managedProjectInput{}, managedManifestIssue("certificates.names", cert.ID, fmt.Errorf("certificate %q: %w", cert.ID, err))
		}
		specs[cert.ID] = cert
	}
	targets, services := make(map[string]managedTarget), make(map[string]bool)
	for _, target := range config.Targets {
		_, ok := specs[target.Certificate]
		if compose == "" || !managedID.MatchString(target.ID) || !composeServiceName.MatchString(target.Service) ||
			targets[target.ID].ID != "" || services[target.Service] || !ok {
			return managedProjectInput{}, managedManifestIssue("targets", target.ID, fmt.Errorf("invalid, duplicate or unsupported Compose target %q", target.ID))
		}
		targets[target.ID], services[target.Service] = target, true
	}
	if compose != "" && len(config.Targets) == 0 {
		return managedProjectInput{}, managedManifestIssue("targets", "", fmt.Errorf("compose_file requires at least one target"))
	}
	var nodes []nodeProbe
	var hosts []managedCheck
	endpoints := make(map[string]projectEndpointList)
	ids := make(map[string]bool)
	targetChecks := make(map[string]bool)
	managedAddresses := make(map[string]string)
	for _, check := range config.Checks {
		cert, ok := specs[check.Certificate]
		if !ok || !managedID.MatchString(check.ID) || ids[check.ID] {
			return managedProjectInput{}, managedManifestIssue("checks", check.ID, fmt.Errorf("invalid or duplicate check %q", check.ID))
		}
		ids[check.ID] = true
		if check.Kind == "external_tls" {
			if err := validateExternalCheck(check, cert); err != nil {
				return managedProjectInput{}, managedManifestIssue("checks", check.ID, fmt.Errorf("check %q: %w", check.ID, err))
			}
			continue
		}
		if check.VerifierKey != "" {
			return managedProjectInput{}, managedManifestIssue("checks.verifier_key", check.ID, fmt.Errorf("check %q has a verifier key without external_tls", check.ID))
		}
		switch check.Kind {
		case "tls":
			if check.Service != "" || check.Port != 0 || check.Path != "" {
				return managedProjectInput{}, managedManifestIssue("checks", check.ID, fmt.Errorf("TLS check %q contains Node fields", check.ID))
			}
			if check.ClientCertificate != nil && !specs[*check.ClientCertificate].Client {
				return managedProjectInput{}, managedManifestIssue("checks.client_certificate", check.ID, fmt.Errorf("check %q needs an issued client certificate", check.ID))
			}
			if check.ClientTarget != "" || check.ClientProbe != nil || (check.Target != "" && check.ClientCertificate != nil) {
				client, ok := targets[check.ClientTarget]
				if check.Target == "" || check.Target == check.ClientTarget || !ok || check.ClientProbe == nil ||
					check.ClientCertificate == nil || *check.ClientCertificate != client.Certificate {
					return managedProjectInput{}, managedManifestIssue("checks", check.ID, fmt.Errorf("managed mTLS check %q needs matching server and client targets and a client probe", check.ID))
				}
				if _, err := projectHealthPath(check.ClientProbe.Path); err != nil || check.ClientProbe.Port < 1 || check.ClientProbe.Port > 65535 {
					return managedProjectInput{}, managedManifestIssue("checks.client_probe", check.ID, fmt.Errorf("invalid client probe for check %q", check.ID))
				}
				targetChecks[client.ID] = true
			}
			endpoint := projectEndpoint{Address: check.Address, ServerName: check.ServerName, ClientEntry: check.ClientCertificate, HealthPath: check.HealthPath}
			parsed, err := prepareProjectTLSEndpoints(projectEndpointList{endpoint})
			if err != nil {
				return managedProjectInput{}, managedManifestIssue("checks", check.ID, fmt.Errorf("check %q: %w", check.ID, err))
			}
			if check.Target != "" {
				if cert.Client || targets[check.Target].Certificate != check.Certificate {
					return managedProjectInput{}, managedManifestIssue("checks.target", check.ID, fmt.Errorf("TLS check %q does not match its Compose target certificate", check.ID))
				}
				ip, _ := netip.ParseAddrPort(parsed[0].address)
				if !ip.Addr().IsLoopback() && !strings.HasPrefix(parsed[0].address, "localhost:") {
					return managedProjectInput{}, managedManifestIssue("checks.address", check.ID, fmt.Errorf("Compose target check %q must use a loopback address", check.ID))
				}
				if prior := managedAddresses[parsed[0].address]; prior != "" && prior != check.Target {
					return managedProjectInput{}, managedManifestIssue("checks.address", check.ID, fmt.Errorf("Compose targets %q and %q must have distinct TLS addresses", prior, check.Target))
				}
				managedAddresses[parsed[0].address] = check.Target
				targetChecks[check.Target] = true
			}
			template, _, _ := leafTemplate(cert.Names, cert.Client)
			// VerifyHostname expects a parsed leaf; use the template's SANs and
			// the same hostname checker that will later evaluate the issued leaf.
			if err := template.VerifyHostname(parsed[0].name); err != nil {
				return managedProjectInput{}, managedManifestIssue("checks.server_name", check.ID, fmt.Errorf("check %q: %w", check.ID, err))
			}
			endpoints[cert.ID] = append(endpoints[cert.ID], endpoint)
		case "node":
			if check.Address != "" || check.Target != "" || check.ServerName != nil || check.ClientCertificate != nil ||
				check.HealthPath != nil || check.ClientProbe != nil || check.ClientTarget != "" {
				return managedProjectInput{}, managedManifestIssue("checks", check.ID, fmt.Errorf("Node check %q contains TLS fields", check.ID))
			}
			nodes = append(nodes, nodeProbe{ID: check.ID, Entry: cert.ID, Service: check.Service, Port: check.Port, Path: check.Path})
		case "host":
			if check.Address != "" || check.Target != "" || check.ServerName != nil || check.ClientCertificate != nil ||
				check.HealthPath != nil || check.ClientProbe != nil || check.ClientTarget != "" ||
				check.Service != "" || check.Port < 1 || check.Port > 65535 {
				return managedProjectInput{}, managedManifestIssue("checks", check.ID, fmt.Errorf("host check %q requires a loopback port and path", check.ID))
			}
			if _, err := projectHealthPath(check.Path); err != nil {
				return managedProjectInput{}, managedManifestIssue("checks.path", check.ID, err)
			}
			hosts = append(hosts, check)
		default:
			return managedProjectInput{}, managedManifestIssue("checks.kind", check.ID, fmt.Errorf("unknown check kind %q", check.Kind))
		}
	}
	for _, target := range config.Targets {
		if !targetChecks[target.ID] {
			return managedProjectInput{}, managedManifestIssue("targets", target.ID, fmt.Errorf("Compose target %q requires its own TLS check or mTLS client probe", target.ID))
		}
	}
	for _, host := range hosts {
		if len(endpoints[host.Certificate]) == 0 {
			return managedProjectInput{}, managedManifestIssue("checks.certificate", host.ID, fmt.Errorf("host check %q requires a TLS check for the same certificate", host.ID))
		}
	}
	var entries []projectEntry
	for id, list := range endpoints {
		entries = append(entries, projectEntry{ID: id, Endpoints: list})
	}
	if _, err := prepareNodeProbes(nodes, entries, compose); err != nil {
		var nodeErr *nodeProbeConfigError
		if errors.As(err, &nodeErr) {
			field := nodeErr.field
			if field == "entry" {
				field = "certificate"
			}
			return managedProjectInput{}, managedManifestIssue("checks."+field, nodeErr.id, err)
		}
		return managedProjectInput{}, managedManifestIssue("compose_file", "", err)
	}
	data, err := json.Marshal(config)
	if err != nil {
		return managedProjectInput{}, err
	}
	return managedProjectInput{config: config, digest: fingerprint(data), composeFile: compose, fileDir: fileDir}, nil
}

func (m managedProjectInput) retirementCoverage() error {
	checked := make(map[string]bool)
	for _, check := range m.config.Checks {
		if check.Kind == "tls" || check.Kind == "external_tls" {
			checked[check.Certificate] = true
			if check.ClientCertificate != nil {
				checked[*check.ClientCertificate] = true
			}
		}
	}
	for _, cert := range m.config.Certificates {
		if !checked[cert.ID] {
			return fmt.Errorf("retirement requires a live check for certificate %q", cert.ID)
		}
	}
	return nil
}

func (s managedStore) registeredProject(state managedAuthority, id string) (managedProjectInput, error) {
	entry := state.project(id).Registration
	if entry.ID == "" {
		return managedProjectInput{}, fmt.Errorf("managed project %q is not registered", id)
	}
	path, err := resolvedPath(entry.Config)
	if err != nil {
		return managedProjectInput{}, err
	}
	if !samePath(path, entry.Config) {
		return managedProjectInput{}, fmt.Errorf("registered project path changed; register the new path explicitly")
	}
	p, err := loadManagedProject(path, state.ID)
	if err == nil && (p.config.ID != entry.ID || p.digest != entry.Digest) {
		err = fmt.Errorf("project differs from the registered configuration; restore it or register the revision")
	}
	return p, err
}

func (s managedStore) register(ctx context.Context, run composeCommand, state *managedAuthority, config, legacy string, report *managedReport) error {
	path, err := resolvedPath(config)
	if err != nil {
		return err
	}
	input, err := loadManagedProject(path, state.ID)
	if err != nil {
		return err
	}
	slot := state.project(input.config.ID)
	if slot.Pending != "" {
		return fmt.Errorf("resolve pending plan %s before registration", slot.Pending)
	}
	if state.Version == 3 {
		slot.Revision = state.Revision + 1
		slot.Last = ""
	}
	if input.config.Version == 7 && (state.Version != 3 || legacy != "") {
		return fmt.Errorf("schema 7 requires v3 state and a native registration")
	}
	if err := s.checkOutputs(input, slot.Deployment); err != nil {
		return err
	}
	if state.Next != "" || state.Previous != "" {
		if slot.Registration.ID != "" && input.digest != slot.Registration.Digest {
			return fmt.Errorf("registered targets and checks cannot change during a CA rotation")
		}
		if err := input.retirementCoverage(); err != nil {
			return err
		}
	}
	if legacy != "" {
		if slot.Registration.ID != "" {
			return fmt.Errorf("--legacy can seed only the first registration")
		}
		deployment, err := s.seedManagedDeployment(ctx, run, *state, input, legacy)
		if err != nil {
			return err
		}
		slot.Deployment = deployment
	}
	slot.Registration = managedRegistration{ID: input.config.ID, Config: path, Digest: input.digest}
	state.setProject(slot)
	if state.Version == 3 {
		state.RegistryRevision++
	}
	state.Revision++
	if err := s.save(state); err != nil {
		return err
	}
	report.Project = input.config.ID
	return nil
}

func managedLegacyID(id string) string {
	if managedID.MatchString(id) {
		return id
	}
	return "legacy-" + fingerprint([]byte(id))[:24]
}

func migrateManagedProject(in, out, ca, project string) error {
	source, err := resolvedPath(in)
	if err != nil {
		return err
	}
	destination, err := resolvedPath(out)
	if err != nil {
		return err
	}
	legacy, err := readProject(source)
	if err != nil {
		return err
	}
	result := managedProject{Version: managedProjectSchema, CA: ca, ID: project}
	if legacy.ComposeFile != nil {
		compose := filepath.Join(filepath.Dir(source), *legacy.ComposeFile)
		relative, err := filepath.Rel(filepath.Dir(destination), compose)
		if err != nil || !filepath.IsLocal(relative) {
			return fmt.Errorf("write the new project manifest alongside the original Compose project")
		}
		result.Compose = filepath.ToSlash(relative)
	}
	for _, entry := range legacy.Entries {
		id := managedLegacyID(entry.ID)
		var target string
		result.Certificates = append(result.Certificates, managedCertificate{
			ID: id, Names: entry.Names, Days: entry.Days, Client: entry.Client, ECDSA: entry.ECDSA,
		})
		if entry.ComposeService != nil {
			result.Targets = append(result.Targets, managedTarget{ID: id, Service: *entry.ComposeService, Certificate: id})
			target = id
		}
		for _, endpoint := range entry.Endpoints {
			var client *string
			if endpoint.ClientEntry != nil {
				id := managedLegacyID(*endpoint.ClientEntry)
				client = &id
			}
			result.Checks = append(result.Checks, managedCheck{
				ID: fmt.Sprintf("tls-%d", len(result.Checks)+1), Kind: "tls", Certificate: id, Target: target, Address: endpoint.Address,
				ServerName: endpoint.ServerName, ClientCertificate: client, HealthPath: endpoint.HealthPath,
			})
		}
	}
	for _, node := range legacy.NodeProbes {
		result.Checks = append(result.Checks, managedCheck{
			ID: fmt.Sprintf("node-%d", len(result.Checks)+1), Kind: "node", Certificate: managedLegacyID(node.Entry),
			Service: node.Service, Port: node.Port, Path: node.Path,
		})
	}
	if _, err := prepareManagedProject(result, destination, ca); err != nil {
		return fmt.Errorf("legacy project needs explicit mappings: %w", err)
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return writeNewManagedFile(outputFile{path: destination, data: append(data, '\n'), mode: 0644})
}

func (s managedStore) seedManagedDeployment(ctx context.Context, run composeCommand, state managedAuthority, input managedProjectInput, legacy string) (*managedDeployment, error) {
	path, err := resolvedPath(legacy)
	if err != nil {
		return nil, err
	}
	original, err := readProject(path)
	if err != nil {
		return nil, err
	}
	var compose projectCompose
	if input.composeFile != "" {
		var config composeConfiguration
		compose, config, err = managedComposeConfig(ctx, run, input.composeFile, "", 30*time.Second)
		if err != nil {
			return nil, err
		}
		if err := validateManagedServices(input, config); err != nil {
			return nil, err
		}
		if err := state.checkComposeProjectName(input.config.ID, compose.name); err != nil {
			return nil, err
		}
	}
	issuer := state.Current
	ca, err := s.certificate(issuer, false)
	if err != nil {
		return nil, err
	}
	id := newOperationID()
	pins := make(map[string]string)
	entries := make(map[string]projectEntry)
	for _, entry := range original.Entries {
		entries[managedLegacyID(entry.ID)] = entry
	}
	for _, cert := range input.config.Certificates {
		entry, ok := entries[cert.ID]
		if !ok {
			return nil, fmt.Errorf("legacy project has no matching PEM pair for %q", cert.ID)
		}
		dir := filepath.Dir(path)
		validator := &outputPathValidator{}
		var source []string
		for _, field := range []string{entry.CertFile, entry.KeyFile} {
			file, err := projectOutputPath(dir, field)
			if err != nil {
				return nil, err
			}
			resolved, _, err := inspectProjectFile(validator, dir, file)
			if err != nil {
				return nil, err
			}
			source = append(source, resolved)
		}
		unlock, err := lockPEMPair(source)
		if err != nil {
			return nil, err
		}
		err = s.copyManagedPair(id, cert, source, ca, pins)
		unlock()
		if err != nil {
			return nil, err
		}
	}
	d := &managedDeployment{
		Artifact: id, Issuer: issuer, Leaves: pins, ProjectDigest: input.digest,
	}
	if err := s.writeApplicationTrust(d, input.config, issuer, ""); err != nil {
		return nil, err
	}
	if input.composeFile != "" {
		d.ComposeFile, d.ComposeName, d.ComposeDigest = input.composeFile, compose.name, compose.revision
		if err := s.stageComposeArtifact(d, input.config.Targets); err != nil {
			return nil, err
		}
	}
	return d, s.saveArtifactManifest(id, input.config)
}

func (s managedStore) copyManagedPair(artifact string, cert managedCertificate, source []string, ca *x509.Certificate, pins map[string]string) error {
	pair, reason, err := readPEMPair(source)
	if err != nil || reason != "" {
		return fmt.Errorf("legacy certificate %q is unavailable (%s): %v", cert.ID, reason, err)
	}
	template, _, _ := leafTemplate(cert.Names, cert.Client)
	if !matchingSANs(pair.Leaf, template) || !equalSet(pair.Leaf.ExtKeyUsage, template.ExtKeyUsage) || pair.Leaf.IsCA ||
		pair.Leaf.CheckSignatureFrom(ca) != nil ||
		time.Now().Before(pair.Leaf.NotBefore) || time.Now().After(pair.Leaf.NotAfter) {
		return fmt.Errorf("legacy certificate %q does not match the requested names or active CA", cert.ID)
	}
	dest := s.certificateOutput(artifact, cert.ID)
	if err := copyManagedPEM(source, dest); err != nil {
		return err
	}
	pins[cert.ID] = fingerprint(pair.Leaf.Raw)
	return nil
}
