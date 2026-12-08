package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

const managedProjectSchema = 6

type managedProject struct {
	Version      int                  `json:"schema_version"`
	ID           string               `json:"project_id"`
	CA           string               `json:"ca_id"`
	Compose      string               `json:"compose_file,omitempty"`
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
	ID                string  `json:"id"`
	Kind              string  `json:"kind"`
	Certificate       string  `json:"certificate"`
	Target            string  `json:"target,omitempty"`
	Address           string  `json:"address,omitempty"`
	ServerName        *string `json:"server_name,omitempty"`
	ClientCertificate *string `json:"client_certificate,omitempty"`
	HealthPath        *string `json:"health_path,omitempty"`
	Service           string  `json:"service,omitempty"`
	Port              int     `json:"port,omitempty"`
	Path              string  `json:"path,omitempty"`
}

type managedProjectInput struct {
	config      managedProject
	digest      string
	composeFile string
}

func loadManagedProject(path, caID string) (managedProjectInput, error) {
	var config managedProject
	if err := readCAState(path, &config); err != nil {
		return managedProjectInput{}, err
	}
	return prepareManagedProject(config, path, caID)
}

func prepareManagedProject(config managedProject, path, caID string) (managedProjectInput, error) {
	if config.Version != managedProjectSchema || !managedID.MatchString(config.ID) || config.CA != caID ||
		!managedID.MatchString(caID) || len(config.Certificates) == 0 {
		return managedProjectInput{}, fmt.Errorf("project requires schema_version 6, a project ID, matching ca_id and certificates")
	}
	var compose string
	if config.Compose != "" {
		dir := filepath.Dir(path)
		candidate, err := projectOutputPath(dir, config.Compose)
		if err != nil {
			return managedProjectInput{}, err
		}
		compose, err = resolvedPath(candidate)
		if err != nil || !pathInside(dir, compose) {
			return managedProjectInput{}, fmt.Errorf("compose_file must stay within the project directory")
		}
	}
	specs := make(map[string]managedCertificate, len(config.Certificates))
	for _, cert := range config.Certificates {
		if !managedID.MatchString(cert.ID) || specs[cert.ID].ID != "" || len(cert.Names) == 0 || cert.Days < 0 || cert.Days > maxLeafDays {
			return managedProjectInput{}, fmt.Errorf("invalid or duplicate certificate %q", cert.ID)
		}
		if _, _, err := leafTemplate(cert.Names, cert.Client); err != nil {
			return managedProjectInput{}, fmt.Errorf("certificate %q: %w", cert.ID, err)
		}
		specs[cert.ID] = cert
	}
	targets, services := make(map[string]managedTarget), make(map[string]bool)
	for _, target := range config.Targets {
		cert, ok := specs[target.Certificate]
		if compose == "" || !managedID.MatchString(target.ID) || !composeServiceName.MatchString(target.Service) ||
			targets[target.ID].ID != "" || services[target.Service] || !ok || cert.Client {
			return managedProjectInput{}, fmt.Errorf("invalid, duplicate or unsupported Compose target %q", target.ID)
		}
		targets[target.ID], services[target.Service] = target, true
	}
	if compose != "" && len(config.Targets) == 0 {
		return managedProjectInput{}, fmt.Errorf("compose_file requires at least one target")
	}
	var nodes []nodeProbe
	endpoints := make(map[string]projectEndpointList)
	ids := make(map[string]bool)
	targetChecks := make(map[string]bool)
	managedAddresses := make(map[string]string)
	for _, check := range config.Checks {
		cert, ok := specs[check.Certificate]
		if !ok || !managedID.MatchString(check.ID) || ids[check.ID] {
			return managedProjectInput{}, fmt.Errorf("invalid or duplicate check %q", check.ID)
		}
		ids[check.ID] = true
		switch check.Kind {
		case "tls":
			if check.Service != "" || check.Port != 0 || check.Path != "" {
				return managedProjectInput{}, fmt.Errorf("TLS check %q contains Node fields", check.ID)
			}
			if check.ClientCertificate != nil {
				if check.Target != "" || !specs[*check.ClientCertificate].Client {
					return managedProjectInput{}, fmt.Errorf("check %q needs a client certificate and an unmanaged TLS listener", check.ID)
				}
			}
			endpoint := projectEndpoint{Address: check.Address, ServerName: check.ServerName, ClientEntry: check.ClientCertificate, HealthPath: check.HealthPath}
			parsed, err := prepareProjectTLSEndpoints(projectEndpointList{endpoint})
			if err != nil {
				return managedProjectInput{}, fmt.Errorf("check %q: %w", check.ID, err)
			}
			if check.Target != "" {
				if targets[check.Target].Certificate != check.Certificate {
					return managedProjectInput{}, fmt.Errorf("TLS check %q does not match its Compose target certificate", check.ID)
				}
				ip, _ := netip.ParseAddrPort(parsed[0].address)
				if !ip.Addr().IsLoopback() && !strings.HasPrefix(parsed[0].address, "localhost:") {
					return managedProjectInput{}, fmt.Errorf("Compose target check %q must use a loopback address", check.ID)
				}
				if prior := managedAddresses[parsed[0].address]; prior != "" && prior != check.Target {
					return managedProjectInput{}, fmt.Errorf("Compose targets %q and %q must have distinct TLS addresses", prior, check.Target)
				}
				managedAddresses[parsed[0].address] = check.Target
				targetChecks[check.Target] = true
			}
			template, _, _ := leafTemplate(cert.Names, cert.Client)
			// VerifyHostname expects a parsed leaf; use the template's SANs and
			// the same hostname checker that will later evaluate the issued leaf.
			if err := template.VerifyHostname(parsed[0].name); err != nil {
				return managedProjectInput{}, fmt.Errorf("check %q: %w", check.ID, err)
			}
			endpoints[cert.ID] = append(endpoints[cert.ID], endpoint)
		case "node":
			if check.Address != "" || check.Target != "" || check.ServerName != nil || check.ClientCertificate != nil || check.HealthPath != nil {
				return managedProjectInput{}, fmt.Errorf("Node check %q contains TLS fields", check.ID)
			}
			nodes = append(nodes, nodeProbe{ID: check.ID, Entry: cert.ID, Service: check.Service, Port: check.Port, Path: check.Path})
		default:
			return managedProjectInput{}, fmt.Errorf("unknown check kind %q", check.Kind)
		}
	}
	for _, target := range config.Targets {
		if !targetChecks[target.ID] {
			return managedProjectInput{}, fmt.Errorf("Compose target %q requires its own TLS check", target.ID)
		}
	}
	var entries []projectEntry
	for id, list := range endpoints {
		entries = append(entries, projectEntry{ID: id, Endpoints: list})
	}
	if _, err := prepareNodeProbes(nodes, entries, compose); err != nil {
		return managedProjectInput{}, err
	}
	data, err := json.Marshal(config)
	if err != nil {
		return managedProjectInput{}, err
	}
	return managedProjectInput{config: config, digest: fingerprint(data), composeFile: compose}, nil
}

func (m managedProjectInput) retirementCoverage() error {
	checked := make(map[string]bool)
	for _, check := range m.config.Checks {
		if check.Kind == "tls" {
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

func (s managedStore) registeredProject(state managedAuthority) (managedProjectInput, error) {
	if state.Project == nil {
		return managedProjectInput{}, fmt.Errorf("register a managed project first")
	}
	path, err := resolvedPath(state.Project.Config)
	if err != nil {
		return managedProjectInput{}, err
	}
	if !samePath(path, state.Project.Config) {
		return managedProjectInput{}, fmt.Errorf("registered project path changed; register the new path explicitly")
	}
	p, err := loadManagedProject(path, state.ID)
	if err == nil && (p.config.ID != state.Project.ID || p.digest != state.Project.Digest) {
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
	if state.Project != nil && input.config.ID != state.Project.ID {
		return fmt.Errorf("this authority already manages project %q", state.Project.ID)
	}
	if state.Project != nil && input.digest != state.Project.Digest && (state.Next != "" || state.Previous != "") {
		return fmt.Errorf("registered targets and checks cannot change during a CA rotation")
	}
	if legacy != "" {
		if state.Project != nil {
			return fmt.Errorf("--legacy can seed only the first registration")
		}
		if err := s.seedManagedDeployment(ctx, run, state, input, legacy); err != nil {
			return err
		}
	}
	state.Project = &managedRegistration{ID: input.config.ID, Config: path, Digest: input.digest}
	state.Revision++
	if err := s.save(state); err != nil {
		return err
	}
	report.Project = state.Project.ID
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
	return writeNewManagedFile(destination, append(data, '\n'), 0644)
}

func (s managedStore) seedManagedDeployment(ctx context.Context, run composeCommand, state *managedAuthority, input managedProjectInput, legacy string) error {
	path, err := resolvedPath(legacy)
	if err != nil {
		return err
	}
	original, err := readProject(path)
	if err != nil {
		return err
	}
	ca, err := s.certificate(state.Current, false)
	if err != nil {
		return err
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
			return fmt.Errorf("legacy project has no matching PEM pair for %q", cert.ID)
		}
		dir := filepath.Dir(path)
		validator := &outputPathValidator{}
		var source []string
		for _, field := range []string{entry.CertFile, entry.KeyFile} {
			file, err := projectOutputPath(dir, field)
			if err != nil {
				return err
			}
			resolved, _, err := inspectProjectFile(validator, dir, file)
			if err != nil {
				return err
			}
			source = append(source, resolved)
		}
		unlock, err := lockPEMPair(source)
		if err != nil {
			return err
		}
		err = s.copyManagedPair(id, cert, source, ca, pins)
		unlock()
		if err != nil {
			return err
		}
	}
	state.Deployment = &managedDeployment{
		Artifact: id, Issuer: state.Current, Leaves: pins, ProjectDigest: input.digest,
	}
	if input.composeFile != "" {
		compose, config, err := managedComposeConfig(ctx, run, input.composeFile, "", 30*time.Second)
		if err != nil {
			return err
		}
		if err := validateManagedServices(input, config); err != nil {
			return err
		}
		services, err := s.writeComposeOverride(id, input.config.Targets)
		if err != nil {
			return err
		}
		state.Deployment.ComposeFile = input.composeFile
		state.Deployment.ComposeName = compose.name
		state.Deployment.ComposeDigest = compose.revision
		state.Deployment.Services = services
	}
	return s.saveArtifactManifest(id, input.config)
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
