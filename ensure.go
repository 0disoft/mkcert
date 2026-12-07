package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gofrs/flock"
)

const ensureLockName = ".mkcert-ensure.lock"

type ensureReport struct {
	SchemaVersion int       `json:"schema_version"`
	Action        string    `json:"action"`
	CertFile      string    `json:"cert_file"`
	KeyFile       string    `json:"key_file"`
	NotAfter      time.Time `json:"not_after"`
}

func (m *mkcert) ensureCertificate(tpl *x509.Certificate, hosts, outputs []string, selection trustSelection, stdout io.Writer) error {
	paths, err := m.validateOutputPaths(outputs)
	if err != nil {
		return err
	}
	existing, hadFiles, err := m.reusablePair(paths, tpl, false)
	if err != nil {
		return err
	}
	if existing == nil {
		unlock, err := lockEnsuredPair(paths)
		if err != nil {
			return err
		}
		defer unlock()
		// Another process might have issued while we waited for the locks.
		existing, hadFiles, err = m.reusablePair(paths, tpl, true)
		if err != nil {
			return err
		}
	}

	report := ensureReport{SchemaVersion: 1, CertFile: outputs[0], KeyFile: outputs[1], NotAfter: tpl.NotAfter}
	if existing != nil {
		if m.installMode {
			if err := m.reportTrust(selection, installTrust); err != nil {
				return err
			}
		}
		report.Action, report.NotAfter = "reused", existing.NotAfter
	} else {
		if err := m.loadCAKey(); err != nil {
			return err
		}
		if err := m.prepareTrust(selection); err != nil {
			return err
		}
		if err := m.issueCert(tpl, hosts, paths); err != nil {
			return err
		}
		report.Action = "created"
		if hadFiles {
			report.Action = "renewed"
		}
	}
	if m.jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	log.Printf("Certificate and key %s at %q and %q (expires %s)", report.Action, report.CertFile,
		report.KeyFile, report.NotAfter.Format(time.RFC3339))
	return nil
}

func (m *mkcert) reusablePair(paths []string, tpl *x509.Certificate, createCA bool) (*x509.Certificate, bool, error) {
	existing, hadFiles, err := readExistingPair(paths)
	// The warm path needs only the PEM files and public CA. Avoid creating
	// lock files in a directory containing an already usable pair.
	if err != nil || (!createCA && existing == nil) {
		return nil, hadFiles, err
	}
	found, err := m.loadCA(createCA, false)
	if err != nil || !found {
		return nil, hadFiles, err
	}
	if err := setLeafValidity(tpl, m.caCert, time.Now(), m.days); err != nil {
		return nil, hadFiles, err
	}
	if canReuseCertificate(existing, tpl, m.caCert, m.days, m.ecdsa) {
		return existing, hadFiles, nil
	}
	return nil, hadFiles, nil
}

func lockEnsuredPair(paths []string) (func(), error) {
	// Acquire output directories in a stable order, including two directories
	// on different filesystems. Retain the lock files so every process opens
	// the same file even when another process is waiting.
	dirs := []string{filepath.Dir(paths[0]), filepath.Dir(paths[1])}
	if samePath(dirs[0], dirs[1]) {
		dirs = dirs[:1]
	}
	slices.SortFunc(dirs, func(a, b string) int {
		if order := cmp.Compare(strings.ToLower(a), strings.ToLower(b)); order != 0 {
			return order
		}
		return cmp.Compare(a, b)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var locks []*flock.Flock
	unlock := func() {
		for _, lock := range locks {
			_ = lock.Unlock()
		}
	}
	for _, dir := range dirs {
		name := filepath.Join(dir, ensureLockName)
		if err := validateOutput(name); err != nil {
			unlock()
			return nil, err
		}
		lock := flock.New(name, flock.SetPermissions(0600))
		locked, err := lock.TryLockContext(ctx, 50*time.Millisecond)
		if !locked {
			unlock()
			if err != nil {
				return nil, fmt.Errorf("lock certificate outputs in %q: %w", dir, err)
			}
			return nil, fmt.Errorf("lock certificate outputs in %q: another process is updating them", dir)
		}
		locks = append(locks, lock)
	}
	return unlock, nil
}

func readExistingPair(paths []string) (*x509.Certificate, bool, error) {
	var data [2][]byte
	var found [2]bool
	for i, path := range paths {
		content, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, false, fmt.Errorf("read existing PEM %q: %w", path, err)
		}
		block, rest := pem.Decode(bytes.TrimSpace(content))
		if block != nil && len(bytes.TrimSpace(rest)) == 0 {
			data[i] = content
		}
		found[i] = true
	}
	if data[0] == nil || data[1] == nil {
		return nil, found[0] || found[1], nil
	}
	pair, err := tls.X509KeyPair(data[0], data[1])
	if err != nil {
		return nil, true, nil
	}
	leaf := pair.Leaf
	if leaf == nil {
		// GODEBUG can disable tls.X509KeyPair's parsed certificate result.
		leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, true, nil
		}
	}
	return leaf, true, nil
}

func canReuseCertificate(leaf, wanted, ca *x509.Certificate, days int, ecdsaKey bool) bool {
	if leaf == nil || leaf.IsCA || leaf.NotAfter.After(ca.NotAfter) ||
		leaf.KeyUsage != wanted.KeyUsage || len(leaf.UnknownExtKeyUsage) > 0 ||
		!equalSet(leaf.ExtKeyUsage, wanted.ExtKeyUsage) || !matchingSANs(leaf, wanted) {
		return false
	}
	switch key := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsaKey || key.Params().BitSize != 256 {
			return false
		}
	case *rsa.PublicKey:
		if ecdsaKey || key.N.BitLen() < 2048 {
			return false
		}
	default:
		return false
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if days > 0 && lifetime > time.Duration(days)*certificateDay {
		return false
	}
	now := wanted.NotBefore
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	// Short certificates get a proportionally shorter renewal window.
	renewBefore := min(30*certificateDay, lifetime/10)
	if leaf.NotAfter.Sub(now) <= renewBefore && wanted.NotAfter.After(leaf.NotAfter) {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

func equalSet[T cmp.Ordered](a, b []T) bool {
	sortedSet := func(values []T) []T {
		sorted := slices.Clone(values)
		slices.Sort(sorted)
		return slices.Compact(sorted)
	}
	return slices.Equal(sortedSet(a), sortedSet(b))
}

func matchingSANs(leaf, wanted *x509.Certificate) bool {
	names := func(c *x509.Certificate) []string {
		var result []string
		for _, dns := range c.DNSNames {
			result = append(result, "dns:"+strings.ToLower(dns))
		}
		for _, ip := range c.IPAddresses {
			result = append(result, "ip:"+ip.String())
		}
		for _, email := range c.EmailAddresses {
			result = append(result, "email:"+email)
		}
		for _, uri := range c.URIs {
			result = append(result, "uri:"+uri.String())
		}
		return result
	}
	actual := names(leaf)
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		// x509.Certificate omits unrecognized SAN types, so compare the encoded
		// count too. An unrelated name type should not silently survive reuse.
		var entries []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &entries)
		if err != nil || len(rest) != 0 || len(entries) != len(actual) {
			return false
		}
	}
	return equalSet(actual, names(wanted))
}

func writeEnsuredPair(outputs []outputFile) error {
	certPath := outputs[0].path
	if err := validateOutput(certPath); err != nil {
		return err
	}
	info, err := os.Stat(certPath)
	if errors.Is(err, os.ErrNotExist) {
		return writeFilesWithRollback(outputs, func() error { return os.Remove(certPath) })
	}
	if err != nil {
		return fmt.Errorf("inspect certificate before renewal: %w", err)
	}
	original, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("back up certificate before renewal: %w", err)
	}
	backup, err := stageOutput(outputFile{path: certPath, data: original, mode: 0600})
	if err != nil {
		return err
	}
	keepBackup := false
	defer func() {
		if !keepBackup {
			_ = os.Remove(backup)
		}
	}()
	return writeFilesWithRollback(outputs, func() error {
		if err := os.Rename(backup, certPath); err != nil {
			keepBackup = true
			return fmt.Errorf("restore previous certificate from %q: %w", backup, err)
		}
		if err := os.Chmod(certPath, info.Mode().Perm()); err != nil {
			return fmt.Errorf("restore previous certificate permissions: %w", err)
		}
		return nil
	})
}
