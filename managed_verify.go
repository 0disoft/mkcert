package main

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"sync"
	"time"
)

// managedParallelChecks runs read-only work and waits for every started check.
// Callers keep results by input index and handle cancellation before mutating state.
func managedParallelChecks(ctx context.Context, count, parallel int, check func(int)) {
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(count, max(parallel, 1)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				check(i)
			}
		})
	}
	defer func() {
		close(jobs)
		workers.Wait()
	}()
	for i := range count {
		select {
		case jobs <- i:
		case <-ctx.Done():
			return
		}
	}
}

type managedTLSChecks struct {
	checks    []managedCheck
	endpoints []projectTLSEndpoint
}

type managedVerification struct {
	certificates []managedCertificate
	tls          map[string]managedTLSChecks
	tlsIndices   map[string]int
	nodes        []nodeProbe
	hosts        []nodeProbe
	nodeClients  map[string]string
	deployments  map[string]string
}

func prepareManagedVerification(project managedProject) (managedVerification, error) {
	prepared := managedVerification{
		certificates: project.Certificates,
		tls:          make(map[string]managedTLSChecks),
		tlsIndices:   make(map[string]int),
		nodeClients:  make(map[string]string),
		deployments:  make(map[string]string),
	}
	endpoints := make(map[string]projectEndpointList)
	targets := make(map[string]managedTarget, len(project.Targets))
	for _, target := range project.Targets {
		targets[target.ID] = target
	}
	for _, check := range project.Checks {
		prepared.deployments[check.ID] = check.Deployment
		switch check.Kind {
		case "tls":
			tls := prepared.tls[check.Certificate]
			prepared.tlsIndices[check.ID] = len(tls.checks)
			tls.checks = append(tls.checks, check)
			prepared.tls[check.Certificate] = tls
			endpoints[check.Certificate] = append(endpoints[check.Certificate], projectEndpoint{
				Address: check.Address, ServerName: check.ServerName, ClientEntry: check.ClientCertificate, HealthPath: check.HealthPath,
			})
			if check.ClientTarget != "" {
				target := targets[check.ClientTarget]
				path, err := projectHealthPath(check.ClientProbe.Path)
				if err != nil {
					return managedVerification{}, err
				}
				prepared.nodes = append(prepared.nodes, nodeProbe{ID: check.ID, Entry: check.Certificate, Service: target.Service, Port: check.ClientProbe.Port, Path: path})
				prepared.nodeClients[check.ID] = target.Certificate
			}
		case "node":
			path, err := projectHealthPath(check.Path)
			if err != nil {
				return managedVerification{}, err
			}
			prepared.nodes = append(prepared.nodes, nodeProbe{ID: check.ID, Entry: check.Certificate, Service: check.Service, Port: check.Port, Path: path})
		case "host":
			path, err := projectHealthPath(check.Path)
			if err != nil {
				return managedVerification{}, err
			}
			prepared.hosts = append(prepared.hosts, nodeProbe{ID: check.ID, Entry: check.Certificate, Port: check.Port, Path: path})
		}
	}
	for _, spec := range project.Certificates {
		tls := prepared.tls[spec.ID]
		list, err := prepareProjectTLSEndpoints(endpoints[spec.ID])
		if err != nil {
			return managedVerification{}, err
		}
		tls.endpoints = list
		prepared.tls[spec.ID] = tls
	}
	return prepared, nil
}

func (v managedVerification) forChecks(checks []managedCheck) managedVerification {
	ids := make(map[string]bool, len(checks))
	scoped := managedVerification{certificates: v.certificates, tls: make(map[string]managedTLSChecks), nodeClients: v.nodeClients, deployments: v.deployments}
	for _, check := range checks {
		ids[check.ID] = true
		if check.Kind != "tls" {
			continue
		}
		tls := v.tls[check.Certificate]
		i := v.tlsIndices[check.ID]
		selected := scoped.tls[check.Certificate]
		selected.checks = append(selected.checks, tls.checks[i])
		selected.endpoints = append(selected.endpoints, tls.endpoints[i])
		scoped.tls[check.Certificate] = selected
	}
	for _, probe := range v.nodes {
		if ids[probe.ID] {
			scoped.nodes = append(scoped.nodes, probe)
		}
	}
	for _, probe := range v.hosts {
		if ids[probe.ID] {
			scoped.hosts = append(scoped.hosts, probe)
		}
	}
	return scoped
}

func (s managedStore) verifyManagedDeployment(ctx context.Context, compose projectCompose, cfg composeConfiguration, d managedDeployment, input managedProject, ca *x509.Certificate, timeout time.Duration, report *managedReport) error {
	prepared, err := prepareManagedVerification(input)
	if err != nil {
		return err
	}
	return s.verifyManagedChecks(ctx, compose, cfg, d, prepared, ca, timeout, report)
}

func (s managedStore) verifyManagedChecks(ctx context.Context, compose projectCompose, cfg composeConfiguration, d managedDeployment, checks managedVerification, ca *x509.Certificate, timeout time.Duration, report *managedReport) error {
	plan := projectPlan{dir: filepath.Dir(s.artifact(d.Artifact)), clients: make(map[string]certificateOutput)}
	for _, spec := range checks.certificates {
		output := s.certificateOutput(d.certificateArtifact(spec.ID), spec.ID)
		plan.pairs = append(plan.pairs, projectPair{id: spec.ID, output: output, endpoints: checks.tls[spec.ID].endpoints})
		if spec.Client {
			plan.clients[spec.ID] = output
		}
	}
	mtls := plan.hasMTLSEndpoints()
	m := &mkcert{verifyTLSTimeout: timeout, verifyMTLS: mtls, requireClientCert: mtls}
	tls, err := m.verifyDeployment(ctx, plan, projectPathPolicy{}, ca, d.Leaves, true)
	indices := make(map[string]int)
	for i := range tls.Results {
		row := &tls.Results[i]
		check := checks.tls[row.ProjectID].checks[indices[row.ProjectID]]
		indices[row.ProjectID]++
		row.CheckID, row.TargetID = check.ID, check.Target
		if check.Deployment != "" {
			row.DeploymentID = check.Deployment
		}
	}
	report.TLS = tls
	if err != nil {
		return err
	}
	var nodeErr, hostErr error
	if len(checks.nodes) > 0 {
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		report.Node = newNodeProbeResults(checks.nodes, d.Leaves)
		for i := range report.Node {
			report.Node[i].DeploymentID = checks.deployments[report.Node[i].ID]
			report.Node[i].ExpectedClient = d.Leaves[checks.nodeClients[report.Node[i].ID]]
		}
		nodeErr = verifyNodeProbeResults(probeCtx, compose, cfg, report.Node)
	}
	if len(checks.hosts) > 0 {
		report.Host = newNodeProbeResults(checks.hosts, d.Leaves)
		for i := range report.Host {
			report.Host[i].DeploymentID = checks.deployments[report.Host[i].ID]
		}
		hostCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		hostErr = verifyHostProbes(hostCtx, report.Host)
	}
	return errors.Join(nodeErr, hostErr)
}
