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
	name, err := idna.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || !hostnameRegexp.MatchString(name) || strings.Contains(name, "*") || strings.Contains(name, "..") {
		return tlsEndpoint{}, fmt.Errorf("invalid TLS hostname %q", host)
	}
	// Preserve an explicit DNS root label for resolution. X.509 checks and
	// SNI use the hostname without it.
	dialHost := name
	if strings.HasSuffix(host, ".") {
		dialHost += "."
	}
	return tlsEndpoint{net.JoinHostPort(dialHost, port), name}, nil
}

type tlsVerificationReport struct {
	SchemaVersion int        `json:"schema_version"`
	Endpoint      string     `json:"endpoint"`
	ServerName    string     `json:"server_name,omitempty"`
	Status        string     `json:"status"`
	ReasonCode    string     `json:"reason_code"`
	ExpectedCA    string     `json:"expected_ca_fingerprint_sha256,omitempty"`
	ServerSHA256  string     `json:"server_fingerprint_sha256,omitempty"`
	NotBefore     *time.Time `json:"not_before,omitempty"`
	NotAfter      *time.Time `json:"not_after,omitempty"`
	ProjectID     string     `json:"project_id,omitempty"`
	ProjectCert   string     `json:"project_cert_file,omitempty"`
	ProjectSHA256 string     `json:"project_fingerprint_sha256,omitempty"`
	Detail        string     `json:"detail,omitempty"`
}

func (r *tlsVerificationReport) setPeer(cert *x509.Certificate) {
	r.ServerSHA256 = fingerprint(cert.Raw)
	r.NotBefore, r.NotAfter = &cert.NotBefore, &cert.NotAfter
}

func (m *mkcert) runTLSVerification(stdout io.Writer) error {
	report := tlsVerificationReport{SchemaVersion: 1, Endpoint: m.verifyTLSAddress, Status: "failed"}
	err := m.verifyTLSServer(&report)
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

func (m *mkcert) verifyTLSServer(report *tlsVerificationReport) error {
	report.ReasonCode = "invalid_endpoint"
	endpoint, err := parseTLSEndpoint(m.verifyTLSAddress)
	if err != nil {
		return err
	}
	report.ServerName = endpoint.name
	report.ReasonCode = "ca_unavailable"
	m.CAROOT, m.rotationDirs, err = activeCAROOT()
	if err != nil {
		return err
	}
	found, err := m.loadPublicCA(false)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("no local CA certificate found in CAROOT")
	}
	report.ExpectedCA = fingerprint(m.caCert.Raw)
	if m.configFile != "" {
		report.ReasonCode = "project_certificate_unavailable"
		report.ProjectID = m.projectEntries[0]
		if err := m.loadProjectLeaf(report); err != nil {
			return err
		}
	}

	roots := x509.NewCertPool()
	roots.AddCert(m.caCert)
	ctx, cancel := context.WithTimeout(context.Background(), m.verifyTLSTimeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.address)
	if err != nil {
		report.ReasonCode = tlsErrorReason(err, "connection_failed")
		return err
	}
	defer conn.Close()
	client := tls.Client(conn, &tls.Config{
		RootCAs: roots, ServerName: endpoint.name,
		MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
	})
	if err := client.HandshakeContext(ctx); err != nil {
		report.ReasonCode = tlsErrorReason(err, "tls_failed")
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) && len(verification.UnverifiedCertificates) != 0 {
			report.setPeer(verification.UnverifiedCertificates[0])
		}
		return err
	}
	report.setPeer(client.ConnectionState().PeerCertificates[0])
	if report.ProjectSHA256 != "" && report.ServerSHA256 != report.ProjectSHA256 {
		report.ReasonCode = "certificate_mismatch"
		return fmt.Errorf("server presents a different certificate from project entry %q", report.ProjectID)
	}
	report.Status, report.ReasonCode = "verified", "ready"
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

func (m *mkcert) loadProjectLeaf(report *tlsVerificationReport) error {
	plan, err := m.preflightProject()
	if err != nil {
		return fmt.Errorf("validate project configuration: %w", err)
	}
	pair := plan.pairs[0]
	paths, err := inspectPairPaths(&plan.validator, pair.output, true)
	if err != nil {
		return err
	}
	report.ProjectCert = paths[0]
	// inspectPairPaths has just checked both outputs with Lstat.
	file, err := os.Open(report.ProjectCert)
	if err != nil {
		return fmt.Errorf("read project certificate: %w", err)
	}
	defer file.Close()
	const maxPEM = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxPEM+1))
	if err != nil {
		return fmt.Errorf("read project certificate: %w", err)
	}
	data = bytes.TrimSpace(data)
	block, _ := pem.Decode(data)
	if len(data) > maxPEM || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) ||
		block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("expected a leaf certificate in %q", report.ProjectCert)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse project certificate: %w", err)
	}
	report.ProjectSHA256 = fingerprint(cert.Raw)
	return nil
}
