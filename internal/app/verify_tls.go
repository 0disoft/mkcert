package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/verification"
)

type tlsVerificationReport struct {
	SchemaVersion int `json:"schema_version"`
	verification.Result
}

func (m *mkcert) runTLSVerification(stdout io.Writer) error {
	report := tlsVerificationReport{
		SchemaVersion: 1,
		Result:        verification.Result{Endpoint: m.verifyTLSAddress, Status: "failed"},
	}
	err := m.verifyTLSServer(&report.Result)
	if err != nil {
		report.Detail = err.Error()
	}
	if m.jsonOutput {
		return errors.Join(err, writeIssuanceJSON(stdout, report))
	}
	_, writeErr := fmt.Fprintf(stdout, "TLS %s [%s] for %q\n", report.Status, report.ReasonCode, report.Endpoint)
	if writeErr == nil && report.ServerSHA256 != "" {
		_, writeErr = fmt.Fprintf(stdout, "Server certificate SHA-256 %s, expires %s\n",
			report.ServerSHA256, report.NotAfter.Format(time.RFC3339))
	}
	return errors.Join(err, writeErr)
}

func (m *mkcert) verifyTLSServer(report *verification.Result) error {
	report.ReasonCode = "invalid_endpoint"
	endpoint, err := verification.ParseEndpoint(m.verifyTLSAddress)
	if err != nil {
		return err
	}
	report.ServerName = endpoint.Name
	report.ReasonCode = "ca_unavailable"
	roots, err := m.loadTLSRoots()
	if err != nil {
		return err
	}
	report.ExpectedCA = certificate.Fingerprint(m.caCert.Raw)
	if m.configFile != "" {
		report.ReasonCode = "project_certificate_unavailable"
		report.ProjectID = m.projectEntries[0]
		plan, policy, err := m.preflightProject(false)
		if err != nil {
			return fmt.Errorf("validate project configuration: %w", err)
		}
		validator := policy.validator()
		report.ProjectCert, report.ProjectSHA256, err = loadProjectLeaf(&validator, plan.pairs[0].output, policy.publicOnly)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.verifyTLSTimeout)
	defer cancel()
	return verification.VerifyEndpoint(ctx, endpoint, roots, nil, report)
}

func (m *mkcert) loadTLSRoots() (*x509.CertPool, error) {
	if err := m.selectCA(); err != nil {
		return nil, err
	}
	found, err := m.loadCommandCA(false)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("no local CA certificate found in CAROOT")
	}
	roots := x509.NewCertPool()
	roots.AddCert(m.caCert)
	return roots, nil
}

func loadProjectLeaf(validator *outputPathValidator, out certificateOutput, publicOnly bool) (path, sha256 string, err error) {
	if publicOnly {
		path, _, err = validator.inspect(out.file)
		if err != nil {
			return "", "", err
		}
		if !fileio.SamePath(out.file, path) {
			return "", "", fmt.Errorf("output %q resolved to a different location after project validation", out.file)
		}
	} else {
		paths, err := inspectPairPaths(validator, out, true)
		if err != nil {
			return "", "", err
		}
		path = paths[0]
	}
	// Preflight and the check above have confirmed that the leaf path is regular.
	file, err := os.Open(path)
	if err != nil {
		return path, "", fmt.Errorf("read project certificate: %w", err)
	}
	defer file.Close()
	const maxPEM = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxPEM+1))
	if err != nil {
		return path, "", fmt.Errorf("read project certificate: %w", err)
	}
	data = bytes.TrimSpace(data)
	block, _ := pem.Decode(data)
	if len(data) > maxPEM || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) ||
		block == nil || block.Type != "CERTIFICATE" {
		return path, "", fmt.Errorf("expected a leaf certificate in %q", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return path, "", fmt.Errorf("parse project certificate: %w", err)
	}
	return path, certificate.Fingerprint(cert.Raw), nil
}
