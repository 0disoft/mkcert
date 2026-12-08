package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	return parsed.EscapedPath(), nil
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
