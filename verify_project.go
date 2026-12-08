package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
)

const projectTLSWorkers = 4

type projectTLSEndpoint struct {
	label string
	tlsEndpoint
}

func prepareProjectTLSEndpoints(config projectEndpointList) ([]projectTLSEndpoint, error) {
	endpoints := make([]projectTLSEndpoint, 0, len(config))
	for i, target := range config {
		endpoint, err := parseTLSEndpoint(target.Address)
		if err != nil {
			return nil, fmt.Errorf("endpoint %d address %q: %w", i+1, target.Address, err)
		}
		if target.ServerName != nil {
			name := *target.ServerName
			if ip, err := netip.ParseAddr(name); err == nil && ip.Zone() == "" {
				endpoint.name = ip.String()
			} else {
				endpoint.name, err = tlsDNSName(name)
				if err != nil {
					return nil, fmt.Errorf("endpoint %d server_name: %w", i+1, err)
				}
			}
		}
		endpoints = append(endpoints, projectTLSEndpoint{label: target.Address, tlsEndpoint: endpoint})
	}
	return endpoints, nil
}

type projectTLSReport struct {
	SchemaVersion int                     `json:"schema_version"`
	Status        string                  `json:"status"`
	ReasonCode    string                  `json:"reason_code"`
	ExpectedCA    string                  `json:"expected_ca_fingerprint_sha256,omitempty"`
	Results       []tlsVerificationResult `json:"results"`
	Detail        string                  `json:"detail,omitempty"`
}

type pendingProjectTLSCheck struct {
	endpoint    tlsEndpoint
	resultIndex int
}

func (m *mkcert) runProjectTLSVerification(stdout io.Writer) error {
	report := projectTLSReport{SchemaVersion: 1, Status: "failed", Results: []tlsVerificationResult{}}
	err := m.verifyProjectTLS(&report)
	if err != nil {
		report.Detail = err.Error()
	}
	if m.jsonOutput {
		return errors.Join(err, writeIssuanceJSON(stdout, report))
	}
	return errors.Join(err, writeProjectTLSReport(stdout, report))
}

func writeProjectTLSReport(stdout io.Writer, report projectTLSReport) error {
	if _, err := fmt.Fprintf(stdout, "Project TLS %s [%s]\n", report.Status, report.ReasonCode); err != nil {
		return err
	}
	for _, result := range report.Results {
		if _, err := fmt.Fprintf(stdout, "  %q %q as %q: %s [%s]\n", result.ProjectID, result.Endpoint,
			result.ServerName, result.Status, result.ReasonCode); err != nil {
			return err
		}
		if result.Detail != "" {
			if _, err := fmt.Fprintf(stdout, "    %s\n", result.Detail); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *mkcert) verifyProjectTLS(report *projectTLSReport) error {
	report.ReasonCode = "ca_unavailable"
	roots, sha, err := m.projectTLSRoots()
	if err != nil {
		return err
	}
	report.ExpectedCA = sha
	report.ReasonCode = "invalid_project"
	plan, err := m.prepareProjectTLSVerification(m.verifyCABundle != "")
	if err != nil {
		return err
	}
	return m.verifyProjectTLSPlan(plan, roots, report)
}

func (m *mkcert) projectTLSRoots() (*x509.CertPool, string, error) {
	if m.verifyCABundle == "" {
		roots, err := m.loadTLSRoots()
		if err != nil {
			return nil, "", err
		}
		return roots, fingerprint(m.caCert.Raw), nil
	}
	sha, err := parseFingerprint(m.expectedSHA256)
	if err != nil {
		return nil, "", err
	}
	ca, err := readPinnedCA(m.verifyCABundle, sha)
	if err != nil {
		return nil, "", err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return roots, sha, nil
}

func (m *mkcert) prepareProjectTLSVerification(publicOnly bool) (projectPlan, error) {
	plan, err := m.preflightProject(publicOnly)
	if err != nil {
		return projectPlan{}, fmt.Errorf("validate project configuration: %w", err)
	}
	if plan.version != 2 {
		if m.verifyProject {
			return projectPlan{}, fmt.Errorf("-verify-project requires project schema_version 2")
		}
		return projectPlan{}, fmt.Errorf("project TLS verification requires project schema_version 2")
	}
	if err := plan.validateTLSEndpoints(len(m.projectEntries) != 0); err != nil {
		return projectPlan{}, err
	}
	return plan, nil
}

func (plan *projectPlan) validateTLSEndpoints(requireEach bool) error {
	hasEndpoints := false
	for _, pair := range plan.pairs {
		if len(pair.endpoints) == 0 && requireEach {
			return fmt.Errorf("entry %q has no TLS endpoints", pair.id)
		}
		hasEndpoints = hasEndpoints || len(pair.endpoints) != 0
	}
	if !hasEndpoints {
		return fmt.Errorf("project declares no TLS endpoints")
	}
	return nil
}

func (m *mkcert) verifyProjectTLSPlan(plan projectPlan, roots *x509.CertPool, report *projectTLSReport) error {
	var pending []pendingProjectTLSCheck
	for _, pair := range plan.pairs {
		if len(pair.endpoints) == 0 {
			continue
		}
		certPath, sha, err := plan.loadLeaf(pair.output)
		for _, endpoint := range pair.endpoints {
			result := tlsVerificationResult{
				Endpoint: endpoint.label, ServerName: endpoint.name, Status: "failed",
				ProjectID: pair.id, ProjectCert: certPath, ProjectSHA256: sha,
			}
			if err != nil {
				result.ReasonCode, result.Detail = "project_certificate_unavailable", err.Error()
			} else {
				pending = append(pending, pendingProjectTLSCheck{endpoint.tlsEndpoint, len(report.Results)})
			}
			report.Results = append(report.Results, result)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.verifyTLSTimeout)
	defer cancel()
	verifyProjectTLSChecks(ctx, roots, pending, report.Results)
	failures := 0
	for _, result := range report.Results {
		if result.Status != "verified" {
			failures++
		}
	}
	if failures != 0 {
		report.ReasonCode = "verification_failed"
		return fmt.Errorf("%d of %d project TLS endpoints failed verification", failures, len(report.Results))
	}
	report.Status, report.ReasonCode = "verified", "ready"
	return nil
}

func verifyProjectTLSChecks(ctx context.Context, roots *x509.CertPool, pending []pendingProjectTLSCheck, results []tlsVerificationResult) {
	jobs := make(chan pendingProjectTLSCheck)
	var workers sync.WaitGroup
	for range min(projectTLSWorkers, len(pending)) {
		workers.Go(func() {
			for check := range jobs {
				result := &results[check.resultIndex]
				if err := verifyTLSEndpoint(ctx, check.endpoint, roots, result); err != nil {
					result.Detail = err.Error()
				}
			}
		})
	}
	for _, check := range pending {
		jobs <- check
	}
	close(jobs)
	workers.Wait()
}
