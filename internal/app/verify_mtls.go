package app

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"

	"filippo.io/mkcert/internal/fileio"
)

func (plan projectPlan) loadTLSClient(validator *outputPathValidator, id string, publicOnly bool, roots *x509.CertPool) (*tls.Certificate, error) {
	out := plan.clients[id]
	paths := out.paths()
	for i, path := range paths {
		resolved, _, err := inspectProjectFile(validator, plan.dir, path)
		if err != nil {
			return nil, err
		}
		if !publicOnly && !fileio.SamePath(path, resolved) {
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
