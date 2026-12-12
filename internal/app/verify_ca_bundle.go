package app

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"filippo.io/mkcert/internal/certificate"
)

func readPinnedCA(path, expected string) (*x509.Certificate, error) {
	data, err := readPublicPEM(path)
	if err != nil {
		return nil, fmt.Errorf("read public CA bundle: %w", err)
	}
	const maxRoots = 2 // One active root, plus the other root during overlap.
	count := bytes.Count(data, []byte("-----BEGIN "))
	invalid := fmt.Errorf("%q must contain one or two public PEM CA certificates", path)
	if len(data) > maxPublicPEM || count < 1 || count > maxRoots {
		return nil, invalid
	}
	var pinned *x509.Certificate
	seen := make(map[string]bool, count)
	for range count {
		data = bytes.TrimSpace(data)
		block, rest := pem.Decode(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || block == nil ||
			block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, invalid
		}
		data = rest
		sha := certificate.Fingerprint(block.Bytes)
		if seen[sha] {
			return nil, fmt.Errorf("duplicate CA certificate in %q", path)
		}
		seen[sha] = true
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA in %q: %w", path, err)
		}
		if err := checkPublicRoot(ca, sha == expected); err != nil {
			return nil, fmt.Errorf("CA %s in %q: %w", sha, path, err)
		}
		if sha == expected {
			pinned = ca
		}
	}
	if len(bytes.TrimSpace(data)) != 0 {
		return nil, invalid
	}
	if pinned == nil {
		return nil, fmt.Errorf("pinned public CA fingerprint %s not found in %q", expected, path)
	}
	return pinned, nil
}
