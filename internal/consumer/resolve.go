package consumer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/mkcert/internal/certificate"
)

type Result struct {
	ID          string `json:"deployment_id"`
	Phase       string `json:"phase"`
	Certificate string `json:"certificate"`
	CertFile    string `json:"cert_file,omitempty"`
	KeyFile     string `json:"key_file,omitempty"`
	CAFile      string `json:"ca_file,omitempty"`
	Leaf        string `json:"leaf_sha256,omitempty"`
}

var artifactID = regexp.MustCompile("^[a-f0-9]{32}$")
var certificateID = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func read(root *os.Root, name string) ([]byte, error) {
	var path string
	for _, component := range strings.Split(name, "/") {
		path = filepath.Join(path, component)
		info, err := root.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || (path == filepath.FromSlash(name) && !info.Mode().IsRegular()) {
			return nil, fmt.Errorf("invalid deployment path %q", path)
		}
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(data) > limit {
		return nil, fmt.Errorf("deployment file %q too large", name)
	}
	return data, err
}

func (m Manifest) selected() (*Generation, error) {
	if m.Version != 1 {
		return nil, fmt.Errorf("unsupported deployment schema %d", m.Version)
	}
	switch m.Phase {
	case "staged", "reverting":
		return m.Staged, nil
	case "active":
		if m.Active != nil && m.Staged == nil {
			return m.Active, nil
		}
	case "inactive":
		if m.Active == nil && m.Staged == nil {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("invalid deployment phase or generation %q", m.Phase)
}

func validateCertificateID(id string) error {
	if !certificateID.MatchString(id) {
		return fmt.Errorf("invalid certificate ID")
	}
	return nil
}

// Resolve reads exactly one manifest snapshot, even while the publisher switches generations.
func Resolve(directory, id string) (Result, error) {
	var result Result
	if err := validateCertificateID(id); err != nil {
		return result, err
	}
	dir, err := filepath.Abs(directory)
	if err != nil {
		return result, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return result, err
	}
	defer root.Close()
	data, err := read(root, ManifestName)
	if err != nil {
		return result, err
	}
	var m Manifest
	if err = json.Unmarshal(data, &m); err != nil {
		return result, fmt.Errorf("read deployment.json: %w", err)
	}
	g, err := m.selected()
	if err != nil {
		return result, err
	}
	result.Phase, result.Certificate = m.Phase, id
	if g == nil {
		return result, nil
	}
	p, ok := g.Certificates[id]
	if !ok {
		return result, fmt.Errorf("certificate %q missing from selected generation", id)
	}
	expected := NewGeneration(g.ID, map[string]string{id: p.Leaf})
	if !artifactID.MatchString(g.ID) || g.CAFile != expected.CAFile || p != expected.Certificates[id] {
		return result, fmt.Errorf("invalid generation paths")
	}
	cert, err := read(root, p.CertFile)
	if err != nil {
		return result, err
	}
	key, err := read(root, p.KeyFile)
	if err != nil {
		return result, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return result, fmt.Errorf("invalid PEM pair: %w", err)
	}
	if certificate.Fingerprint(pair.Certificate[0]) != p.Leaf {
		return result, fmt.Errorf("leaf fingerprint mismatch")
	}
	ca, err := read(root, g.CAFile)
	if err != nil {
		return result, err
	}
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return result, fmt.Errorf("invalid CA file")
	}
	issuer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return result, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return result, err
	}
	if err = leaf.CheckSignatureFrom(issuer); err != nil {
		return result, fmt.Errorf("issuer mismatch: %w", err)
	}
	result.ID, result.Leaf = g.ID, p.Leaf
	result.CertFile, result.KeyFile, result.CAFile = filepath.Join(dir, p.CertFile), filepath.Join(dir, p.KeyFile), filepath.Join(dir, g.CAFile)
	return result, nil
}

// Stream emits a snapshot immediately. A zero interval selects one-shot mode.
func Stream(ctx context.Context, out io.Writer, dir, id string, interval time.Duration) error {
	if err := validateCertificateID(id); err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	var previous Result
	for {
		// Wait for the first apply, but fail on missing files once a manifest exists.
		if interval > 0 && previous.Phase == "" {
			if _, err := os.Lstat(filepath.Join(dir, ManifestName)); errors.Is(err, os.ErrNotExist) {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(interval):
					continue
				}
			}
		}
		current, err := Resolve(dir, id)
		if err != nil {
			return err
		}
		if current != previous {
			if err := enc.Encode(current); err != nil {
				return err
			}
			previous = current
		}
		if interval == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}
