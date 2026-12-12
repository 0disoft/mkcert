package verification

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"filippo.io/mkcert/internal/certificate"
)

type Endpoint struct {
	Address string
	Name    string
}

func ParseEndpoint(value string) (Endpoint, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return Endpoint{}, fmt.Errorf("expected host:port, with brackets around an IPv6 address")
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return Endpoint{}, fmt.Errorf("expected a numeric port from 1 to 65535")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return Endpoint{net.JoinHostPort(host, port), addr.WithZone("").String()}, nil
	}
	name, err := DNSName(host)
	if err != nil {
		return Endpoint{}, err
	}
	// Preserve an explicit DNS root label for resolution. X.509 checks and
	// SNI use the hostname without it.
	dialHost := name
	if strings.HasSuffix(host, ".") {
		dialHost += "."
	}
	return Endpoint{net.JoinHostPort(dialHost, port), name}, nil
}

func DNSName(host string) (string, error) {
	name, err := idna.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || !certificate.ValidHostname(name) || strings.Contains(name, "*") || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid TLS hostname %q", host)
	}
	return name, nil
}

type Result struct {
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
	WithoutClientCertificate *NoClientCertificateResult `json:"without_client_certificate,omitempty"`
	RequireClientCertificate bool                       `json:"-"`
}

func (r *Result) setPeer(cert *x509.Certificate) {
	r.ServerSHA256 = certificate.Fingerprint(cert.Raw)
	r.NotBefore, r.NotAfter = &cert.NotBefore, &cert.NotAfter
}

func VerifyEndpoint(ctx context.Context, endpoint Endpoint, roots *x509.CertPool, clientCert *tls.Certificate, report *Result) error {
	if err := ctx.Err(); err != nil {
		report.ReasonCode = ErrorReason(err, "connection_failed")
		return err
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.Address)
	if err != nil {
		report.ReasonCode = ErrorReason(err, "connection_failed")
		return err
	}
	defer conn.Close()
	config := &tls.Config{
		RootCAs: roots, ServerName: endpoint.Name,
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
			report.ReasonCode = ErrorReason(err, fallback)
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
			report.ReasonCode = ErrorReason(err, "health_check_failed")
			return err
		}
		if report.RequireClientCertificate {
			result, err := verifyWithoutClientCertificate(ctx, endpoint, roots, report.ServerSHA256, report.HealthPath, client.ConnectionState().Version)
			report.WithoutClientCertificate = &result
			if err != nil {
				report.ReasonCode = ErrorReason(err, result.ReasonCode)
				return err
			}
		}
	}
	report.Status, report.ReasonCode = "verified", "ready"
	return nil
}

func verifyProjectLeaf(cert *x509.Certificate, report *Result) error {
	report.setPeer(cert)
	if report.ProjectSHA256 != "" && report.ServerSHA256 != report.ProjectSHA256 {
		report.ReasonCode = "certificate_mismatch"
		return fmt.Errorf("server presents a different certificate from project entry %q", report.ProjectID)
	}
	return nil
}

func ErrorReason(err error, fallback string) string {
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
