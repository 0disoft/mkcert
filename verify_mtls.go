package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

func projectHealthPath(path string) (string, error) {
	parsed, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(path, "/") ||
		strings.HasPrefix(parsed.Path, "//") || strings.ContainsAny(path, "?#") ||
		strings.ContainsAny(parsed.Path, "\r\n\\") {
		return "", fmt.Errorf("health_path must be an absolute URL path without a host, query or fragment")
	}
	escaped := parsed.EscapedPath()
	if parsed.RawPath == "" || escaped == path || !strings.Contains(path, "%") {
		return escaped, nil
	}
	// EscapedPath can discard RawPath if it contains unescaped characters,
	// which would turn an existing %2F into a path separator. Parsing above
	// already verified that each percent escape is complete.
	var result strings.Builder
	for {
		prefix, escape, found := strings.Cut(path, "%")
		result.WriteString((&url.URL{Path: prefix}).EscapedPath())
		if !found {
			return result.String(), nil
		}
		result.WriteByte('%')
		result.WriteString(escape[:2])
		path = escape[2:]
	}
}

func (plan projectPlan) loadTLSClient(validator *outputPathValidator, id string, publicOnly bool, roots *x509.CertPool) (*tls.Certificate, error) {
	out := plan.clients[id]
	paths := out.paths()
	for i, path := range paths {
		resolved, _, err := inspectProjectFile(validator, plan.dir, path)
		if err != nil {
			return nil, err
		}
		if !publicOnly && !samePath(path, resolved) {
			return nil, fmt.Errorf("output %q resolved to a different location after project validation", path)
		}
		paths[i] = resolved
	}
	pair, reason, err := readPEMPair(paths)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return nil, fmt.Errorf("client PEM pair is unavailable [%s]", reason)
	}
	if pair.Leaf.IsCA || !slices.Contains(pair.Leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return nil, fmt.Errorf("client certificate must be a leaf authorized for client authentication")
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("verify client certificate against the selected CA: %w", err)
	}
	return &pair, nil
}

func verifyTLSHealth(ctx context.Context, client *tls.Conn, endpoint tlsEndpoint, path string) (int, error) {
	_, port, err := net.SplitHostPort(endpoint.address)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(endpoint.name, port)+path, nil)
	if err != nil {
		return 0, err
	}
	request.Close = true
	if deadline, ok := ctx.Deadline(); ok {
		if err := client.SetDeadline(deadline); err != nil {
			return 0, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = client.SetDeadline(time.Now()) })
	defer stop()
	if err := request.Write(client); err != nil {
		return 0, err
	}
	// Read bounded response headers on the already authenticated connection.
	// The caller closes the TLS connection without consuming response bodies.
	const maxHealthHeaders = 64 << 10
	reader := bufio.NewReader(io.LimitReader(client, maxHealthHeaders))
	for {
		response, err := http.ReadResponse(reader, request)
		if err != nil {
			return 0, err
		}
		if response.StatusCode < 200 && response.StatusCode != http.StatusSwitchingProtocols {
			continue
		}
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			return response.StatusCode, nil
		}
		return response.StatusCode, fmt.Errorf("health endpoint returned HTTP %d", response.StatusCode)
	}
}

type noClientCertificateResult struct {
	Status     string `json:"status"`
	ReasonCode string `json:"reason_code"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

func verifyWithoutClientCertificate(ctx context.Context, endpoint tlsEndpoint, roots *x509.CertPool, leaf, path string, version uint16) (noClientCertificateResult, error) {
	result := noClientCertificateResult{Status: "unconfirmed", ReasonCode: "client_certificate_rejection_unconfirmed"}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.address)
	if err != nil {
		return result, fmt.Errorf("dial without a client certificate: %w", err)
	}
	defer conn.Close()
	var peerVerified, requested bool
	client := tls.Client(conn, &tls.Config{
		RootCAs: roots, ServerName: endpoint.name, MinVersion: version, MaxVersion: version, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if fingerprint(state.PeerCertificates[0].Raw) != leaf {
				return fmt.Errorf("unauthenticated check reached a different server certificate")
			}
			peerVerified = true
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			requested = true
			return &tls.Certificate{}, nil
		},
	})
	err = client.HandshakeContext(ctx)
	handshakeFailed := err != nil
	if err == nil && version == tls.VersionTLS13 {
		err = readTLS13ClientCertificateAlert(ctx, client)
	}
	if err == nil {
		result.HTTPStatus, err = verifyTLSHealth(ctx, client, endpoint, path)
	}
	if peerVerified && requested && isClientCertificateAlert(err, handshakeFailed && version == tls.VersionTLS12) {
		return noClientCertificateResult{Status: "rejected", ReasonCode: "client_certificate_required"}, nil
	}
	if result.HTTPStatus != 0 {
		result.Status, result.ReasonCode = "accepted", "client_certificate_optional"
		return result, fmt.Errorf("server accepted TLS without a client certificate (HTTP %d)", result.HTTPStatus)
	}
	return result, fmt.Errorf("could not confirm peer TLS rejection without a client certificate: %w", err)
}

func readTLS13ClientCertificateAlert(ctx context.Context, client *tls.Conn) error {
	// The server can still be processing the final TLS 1.3 client flight.
	// Read its alert before sending HTTP data that could race with its TCP close.
	const alertWait = 100 * time.Millisecond
	deadline := time.Now().Add(alertWait)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := client.SetReadDeadline(deadline); err != nil {
		return err
	}
	var data [1]byte
	if n, err := client.Read(data[:]); n != 0 {
		return fmt.Errorf("server sent application data before the health request")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return client.SetReadDeadline(time.Time{})
}

func isClientCertificateAlert(err error, tls12Handshake bool) bool {
	// For stream TLS, Go wraps the peer alert in a remote net.OpError
	// rather than exposing a tls.AlertError.
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return false
	}
	switch op.Err.Error() {
	case "tls: certificate required", "tls: bad certificate":
		return true
	case "tls: handshake failure":
		// TLS 1.2 permits this alert in response to an empty client
		// certificate. Require it during that handshake, after the
		// authenticated peer requested a client certificate.
		return tls12Handshake
	default:
		return false
	}
}
