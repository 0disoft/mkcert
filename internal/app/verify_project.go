package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/verification"
)

const projectTLSWorkers = 4

type projectTLSEndpoint struct {
	label       string
	clientEntry string
	healthPath  string
	verification.Endpoint
}

func prepareProjectTLSEndpoints(config projectEndpointList) ([]projectTLSEndpoint, error) {
	endpoints := make([]projectTLSEndpoint, 0, len(config))
	for i, target := range config {
		endpoint, err := verification.ParseEndpoint(target.Address)
		if err != nil {
			return nil, fmt.Errorf("endpoint %d address %q: %w", i+1, target.Address, err)
		}
		if target.ServerName != nil {
			name := *target.ServerName
			if ip, err := netip.ParseAddr(name); err == nil && ip.Zone() == "" {
				endpoint.Name = ip.String()
			} else {
				endpoint.Name, err = verification.DNSName(name)
				if err != nil {
					return nil, fmt.Errorf("endpoint %d server_name: %w", i+1, err)
				}
			}
		}
		result := projectTLSEndpoint{label: target.Address, Endpoint: endpoint}
		if target.ClientEntry != nil || target.HealthPath != nil {
			if target.ClientEntry == nil || *target.ClientEntry == "" || target.HealthPath == nil {
				return nil, fmt.Errorf("endpoint %d: client_entry and health_path are required together", i+1)
			}
			result.clientEntry = *target.ClientEntry
			result.healthPath, err = verification.HealthPath(*target.HealthPath)
			if err != nil {
				return nil, fmt.Errorf("endpoint %d: %w", i+1, err)
			}
		}
		endpoints = append(endpoints, result)
	}
	return endpoints, nil
}

type projectTLSReport struct {
	SchemaVersion int                   `json:"schema_version"`
	Status        string                `json:"status"`
	ReasonCode    string                `json:"reason_code"`
	ExpectedCA    string                `json:"expected_ca_fingerprint_sha256,omitempty"`
	AlternateCA   string                `json:"alternate_ca_fingerprint_sha256,omitempty"`
	Results       []verification.Result `json:"results"`
	Detail        string                `json:"detail,omitempty"`
}

type pendingProjectTLSCheck struct {
	endpoint    verification.Endpoint
	resultIndex int
	client      *tls.Certificate
}

func (m *mkcert) runProjectTLSVerification(stdout io.Writer) error {
	report := projectTLSReport{SchemaVersion: 1, Status: "failed", Results: []verification.Result{}}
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
		if result.ClientEntry != "" {
			if _, err := fmt.Fprintf(stdout, "    Client entry %q, health path %q\n", result.ClientEntry, result.HealthPath); err != nil {
				return err
			}
		}
		if result.WithoutClientCertificate != nil {
			if _, err := fmt.Fprintf(stdout, "    Without client certificate: %s [%s]\n",
				result.WithoutClientCertificate.Status, result.WithoutClientCertificate.ReasonCode); err != nil {
				return err
			}
		}
		if result.Attempts > 0 {
			if _, err := fmt.Fprintf(stdout, "    Attempts %d\n", result.Attempts); err != nil {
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
	plan, policy, err := m.prepareProjectTLSVerification(m.verifyCABundle != "")
	if err != nil {
		return err
	}
	return m.verifyProjectTLSPlan(plan, policy, roots, report)
}

func (m *mkcert) projectTLSRoots() (*x509.CertPool, string, error) {
	if m.verifyCABundle == "" {
		roots, err := m.loadTLSRoots()
		if err != nil {
			return nil, "", err
		}
		return roots, certificate.Fingerprint(m.caCert.Raw), nil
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

func (m *mkcert) prepareProjectTLSVerification(publicOnly bool) (projectPlan, projectPathPolicy, error) {
	plan, policy, err := m.preflightProject(publicOnly)
	if err != nil {
		return projectPlan{}, projectPathPolicy{}, fmt.Errorf("validate project configuration: %w", err)
	}
	if plan.version < 2 {
		if m.verifyProject {
			return projectPlan{}, projectPathPolicy{}, fmt.Errorf("-verify-project requires project schema_version 2 or later")
		}
		return projectPlan{}, projectPathPolicy{}, fmt.Errorf("project TLS verification requires project schema_version 2 or later")
	}
	if err := plan.validateTLSEndpoints(len(m.projectEntries) != 0); err != nil {
		return projectPlan{}, projectPathPolicy{}, err
	}
	return plan, policy, nil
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

func (m *mkcert) verifyProjectTLSPlan(plan projectPlan, policy projectPathPolicy, roots *x509.CertPool, report *projectTLSReport) error {
	return m.verifyProjectTLSPlanContext(context.Background(), plan, policy, roots, nil, report)
}

func (m *mkcert) verifyProjectTLSPlanContext(ctx context.Context, plan projectPlan, policy projectPathPolicy, roots *x509.CertPool, expectedLeaves map[string]string, report *projectTLSReport) error {
	if m.requireClientCert && !plan.hasMTLSEndpoints() {
		report.ReasonCode = "invalid_mtls_policy"
		return fmt.Errorf("-require-client-cert requires at least one mTLS endpoint in the verification scope")
	}
	var pending []pendingProjectTLSCheck
	validator := policy.validator()
	type clientResult struct {
		cert *tls.Certificate
		err  error
	}
	clients := make(map[string]clientResult)
	for _, pair := range plan.pairs {
		if len(pair.endpoints) == 0 {
			continue
		}
		certPath, sha, leafErr := loadProjectLeaf(&validator, pair.output, policy.publicOnly)
		if expected, ok := expectedLeaves[pair.id]; leafErr == nil && ok && sha != expected {
			leafErr = fmt.Errorf("entry %q no longer matches the certificate staged for deployment", pair.id)
		}
		for _, endpoint := range pair.endpoints {
			result := verification.Result{
				Endpoint: endpoint.label, ServerName: endpoint.Name, Status: "failed",
				ProjectID: pair.id, ProjectCert: certPath, ProjectSHA256: sha,
				ClientEntry: endpoint.clientEntry, HealthPath: endpoint.healthPath,
				RequireClientCertificate: m.requireClientCert && endpoint.clientEntry != "",
			}
			check := pendingProjectTLSCheck{endpoint: endpoint.Endpoint, resultIndex: len(report.Results)}
			switch {
			case leafErr != nil:
				result.ReasonCode, result.Detail = "project_certificate_unavailable", leafErr.Error()
			case endpoint.clientEntry != "" && !m.verifyMTLS:
				result.ReasonCode, result.Detail = "mtls_not_enabled", "rerun with -mtls to present the configured client certificate"
			case endpoint.clientEntry != "":
				client, known := clients[endpoint.clientEntry]
				if !known {
					client.cert, client.err = plan.loadTLSClient(&validator, endpoint.clientEntry, policy.publicOnly, roots)
					clients[endpoint.clientEntry] = client
				}
				if client.err != nil {
					result.ReasonCode, result.Detail = "client_certificate_unavailable", client.err.Error()
				}
				check.client = client.cert
			}
			if result.ReasonCode == "" {
				pending = append(pending, check)
			}
			report.Results = append(report.Results, result)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, m.verifyTLSTimeout)
	defer cancel()
	verifyProjectTLSChecks(ctx, roots, pending, report.Results, m.verifyWait)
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

func verifyProjectTLSChecks(ctx context.Context, roots *x509.CertPool, pending []pendingProjectTLSCheck, results []verification.Result, wait bool) {
	const retryInterval = 100 * time.Millisecond
	for len(pending) != 0 {
		var retry []bool
		if wait {
			retry = make([]bool, len(pending))
		}
		count := min(projectTLSWorkers, len(pending))
		var attemptLimit time.Duration
		if deadline, ok := ctx.Deadline(); wait && ok && len(pending) > count {
			// Reserve time for queued endpoints. Keep the share large
			// enough for a healthy handshake on a busy machine when the
			// overall deadline allows it.
			waves := (len(pending)-1)/count + 1
			remaining := time.Until(deadline)
			attemptLimit = min(remaining/2, max(300*time.Millisecond, remaining/time.Duration(waves+1)))
		}
		jobs := make(chan int)
		var workers sync.WaitGroup
		for range count {
			workers.Go(func() {
				for i := range jobs {
					check := pending[i]
					result := &results[check.resultIndex]
					if wait && ctx.Err() == nil {
						result.Attempts++
					} else if result.Attempts != 0 {
						// The deadline expired before this retry could start.
						continue
					}
					previous := *result
					result.ReasonCode, result.Detail, result.ServerSHA256 = "", "", ""
					result.NotBefore, result.NotAfter, result.HTTPStatus = nil, nil, 0
					result.WithoutClientCertificate = nil
					attemptCtx, cancel := ctx, func() {}
					// The last wave has no queued work to protect.
					if attemptLimit > 0 && i+count < len(pending) {
						attemptCtx, cancel = context.WithTimeout(ctx, attemptLimit)
					}
					err := verification.VerifyEndpoint(attemptCtx, check.endpoint, roots, check.client, result)
					attemptExpired := errors.Is(attemptCtx.Err(), context.DeadlineExceeded)
					cancel()
					if err != nil {
						// A final retry can run out of time during the handshake.
						// Keep the last observed mismatch until we see another leaf.
						if wait && previous.ReasonCode == "certificate_mismatch" && result.ReasonCode == "timeout" && result.ServerSHA256 == "" {
							*result = previous
							retry[i] = true
							continue
						}
						result.Detail = err.Error()
						if wait {
							retry[i] = (attemptExpired && result.ReasonCode == "timeout") || result.ReasonCode == "certificate_mismatch" ||
								(result.ReasonCode == "connection_failed" && errors.Is(err, connectionRefused))
						}
					}
				}
			})
		}
		for i := range pending {
			jobs <- i
		}
		close(jobs)
		workers.Wait()
		if !wait || ctx.Err() != nil {
			return
		}
		next := pending[:0]
		for i, check := range pending {
			if retry[i] {
				next = append(next, check)
			}
		}
		pending = next
		if len(pending) == 0 {
			return
		}
		timer := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (plan projectPlan) hasMTLSEndpoints() bool {
	for _, pair := range plan.pairs {
		for _, endpoint := range pair.endpoints {
			if endpoint.clientEntry != "" {
				return true
			}
		}
	}
	return false
}
