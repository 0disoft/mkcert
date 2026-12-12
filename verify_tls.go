package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

type tlsEndpoint struct {
	address string
	name    string
}

func parseTLSEndpoint(value string) (tlsEndpoint, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return tlsEndpoint{}, fmt.Errorf("expected host:port, with brackets around an IPv6 address")
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return tlsEndpoint{}, fmt.Errorf("expected a numeric port from 1 to 65535")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return tlsEndpoint{net.JoinHostPort(host, port), addr.WithZone("").String()}, nil
	}
	name, err := tlsDNSName(host)
	if err != nil {
		return tlsEndpoint{}, err
	}
	// Preserve an explicit DNS root label for resolution. X.509 checks and
	// SNI use the hostname without it.
	dialHost := name
	if strings.HasSuffix(host, ".") {
		dialHost += "."
	}
	return tlsEndpoint{net.JoinHostPort(dialHost, port), name}, nil
}

func tlsDNSName(host string) (string, error) {
	name, err := idna.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || !hostnameRegexp.MatchString(name) || strings.Contains(name, "*") || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid TLS hostname %q", host)
	}
	return name, nil
}

type tlsVerificationReport struct {
	SchemaVersion int `json:"schema_version"`
	tlsVerificationResult
}

type tlsVerificationResult struct {
	DeploymentID             string                     `json:"deployment_id,omitempty"`
	CheckID                  string                     `json:"check_id,omitempty"`
	TargetID                 string                     `json:"target_id,omitempty"`
	Endpoint                 string                     `json:"endpoint"`
	ServerName               string                     `json:"server_name,omitempty"`
	Status                   string                     `json:"status"`
	ReasonCode               string                     `json:"reason_code"`
	ExpectedCA               string                     `json:"expected_ca_fingerprint_sha256,omitempty"`
	ServerSHA256             string                     `json:"server_fingerprint_sha256,omitempty"`
	NotBefore                *time.Time                 `json:"not_before,omitempty"`
	NotAfter                 *time.Time                 `json:"not_after,omitempty"`
	ProjectID                string                     `json:"project_id,omitempty"`
	ProjectCert              string                     `json:"project_cert_file,omitempty"`
	ProjectSHA256            string                     `json:"project_fingerprint_sha256,omitempty"`
	ClientEntry              string                     `json:"client_entry,omitempty"`
	HealthPath               string                     `json:"health_path,omitempty"`
	HTTPStatus               int                        `json:"http_status,omitempty"`
	Attempts                 int                        `json:"attempts,omitempty"`
	Detail                   string                     `json:"detail,omitempty"`
	WithoutClientCertificate *noClientCertificateResult `json:"without_client_certificate,omitempty"`
	requireClientCertificate bool
}

func (r *tlsVerificationResult) setPeer(cert *x509.Certificate) {
	r.ServerSHA256 = fingerprint(cert.Raw)
	r.NotBefore, r.NotAfter = &cert.NotBefore, &cert.NotAfter
}

func (m *mkcert) runTLSVerification(stdout io.Writer) error {
	report := tlsVerificationReport{
		SchemaVersion:         1,
		tlsVerificationResult: tlsVerificationResult{Endpoint: m.verifyTLSAddress, Status: "failed"},
	}
	err := m.verifyTLSServer(&report.tlsVerificationResult)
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

func (m *mkcert) verifyTLSServer(report *tlsVerificationResult) error {
	report.ReasonCode = "invalid_endpoint"
	endpoint, err := parseTLSEndpoint(m.verifyTLSAddress)
	if err != nil {
		return err
	}
	report.ServerName = endpoint.name
	report.ReasonCode = "ca_unavailable"
	roots, err := m.loadTLSRoots()
	if err != nil {
		return err
	}
	report.ExpectedCA = fingerprint(m.caCert.Raw)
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
	return verifyTLSEndpoint(ctx, endpoint, roots, nil, report)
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

func verifyTLSEndpoint(ctx context.Context, endpoint tlsEndpoint, roots *x509.CertPool, clientCert *tls.Certificate, report *tlsVerificationResult) error {
	if err := ctx.Err(); err != nil {
		report.ReasonCode = tlsErrorReason(err, "connection_failed")
		return err
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.address)
	if err != nil {
		report.ReasonCode = tlsErrorReason(err, "connection_failed")
		return err
	}
	defer conn.Close()
	config := &tls.Config{
		RootCAs: roots, ServerName: endpoint.name,
		MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
	}
	clientRequested := false
	if clientCert != nil {
		config.NextProtos = []string{"http/1.1"}
		// Check the exact server leaf during the handshake, before Go
		// answers a client certificate request with project credentials.
		config.VerifyConnection = func(state tls.ConnectionState) error {
			return verifyProjectLeaf(state.PeerCertificates[0], report)
		}
		config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			clientRequested = true
			if err := request.SupportsCertificate(clientCert); err != nil {
				return nil, fmt.Errorf("configured client certificate is not supported by the server: %w", err)
			}
			return clientCert, nil
		}
	}
	client := tls.Client(conn, config)
	if err := client.HandshakeContext(ctx); err != nil {
		if report.ReasonCode != "certificate_mismatch" {
			fallback := "tls_failed"
			if clientRequested {
				fallback = "client_auth_failed"
			}
			report.ReasonCode = tlsErrorReason(err, fallback)
		}
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) && len(verification.UnverifiedCertificates) != 0 {
			report.setPeer(verification.UnverifiedCertificates[0])
		}
		return err
	}
	if err := verifyProjectLeaf(client.ConnectionState().PeerCertificates[0], report); err != nil {
		return err
	}
	if clientCert != nil {
		if !clientRequested {
			report.ReasonCode = "client_certificate_not_requested"
			return fmt.Errorf("server did not request a TLS client certificate")
		}
		status, err := verifyTLSHealth(ctx, client, endpoint, report.HealthPath)
		report.HTTPStatus = status
		if err != nil {
			report.ReasonCode = tlsErrorReason(err, "health_check_failed")
			return err
		}
		if report.requireClientCertificate {
			result, err := verifyWithoutClientCertificate(ctx, endpoint, roots, report.ServerSHA256, report.HealthPath, client.ConnectionState().Version)
			report.WithoutClientCertificate = &result
			if err != nil {
				report.ReasonCode = tlsErrorReason(err, result.ReasonCode)
				return err
			}
		}
	}
	report.Status, report.ReasonCode = "verified", "ready"
	return nil
}

func verifyProjectLeaf(cert *x509.Certificate, report *tlsVerificationResult) error {
	report.setPeer(cert)
	if report.ProjectSHA256 != "" && report.ServerSHA256 != report.ProjectSHA256 {
		report.ReasonCode = "certificate_mismatch"
		return fmt.Errorf("server presents a different certificate from project entry %q", report.ProjectID)
	}
	return nil
}

func tlsErrorReason(err error, fallback string) string {
	var networkErr net.Error
	var hostnameErr x509.HostnameError
	var authorityErr x509.UnknownAuthorityError
	var invalidCert x509.CertificateInvalidError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &networkErr) && networkErr.Timeout():
		return "timeout"
	case errors.As(err, &hostnameErr):
		return "hostname_mismatch"
	case errors.As(err, &authorityErr):
		return "chain_untrusted"
	case errors.As(err, &invalidCert) && invalidCert.Reason == x509.Expired:
		return "certificate_time_invalid"
	default:
		return fallback
	}
}

func loadProjectLeaf(validator *outputPathValidator, out certificateOutput, publicOnly bool) (path, sha256 string, err error) {
	if publicOnly {
		path, _, err = validator.inspect(out.file)
		if err != nil {
			return "", "", err
		}
		if !samePath(out.file, path) {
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
	return path, fingerprint(cert.Raw), nil
}
