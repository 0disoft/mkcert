package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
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

func (m *mkcert) ensureCertificate(tpl *x509.Certificate, out certificateOutput, selection trustSelection, stdout io.Writer) error {
	session := issuanceSession{root: m, selection: selection}
	decision, err := session.ensurePair(issuanceSpec{template: *tpl, days: m.days, ecdsa: m.ecdsa}, out)
	if err != nil {
		return err
	}
	action := "created"
	switch decision.action {
	case "reuse":
		if m.installMode {
			if err := m.reportTrust(selection, installTrust); err != nil {
				return err
			}
		}
		action = "reused"
	case "renew":
		action = "renewed"
	}
	report := ensureReport{SchemaVersion: 1, Action: action, CertFile: out.file, KeyFile: out.keyFile, NotAfter: *decision.notAfter}
	if m.jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	log.Printf("Certificate and key %s at %q and %q (expires %s)", report.Action, report.CertFile,
		report.KeyFile, report.NotAfter.Format(time.RFC3339))
	return nil
}

type issuanceSpec struct {
	template x509.Certificate
	days     int
	ecdsa    bool
}

type issuanceSession struct {
	root          *mkcert
	selection     trustSelection
	project       bool
	ca            *x509.Certificate
	roots         *x509.CertPool
	publicChecked bool
	publicErr     error
	signer        crypto.Signer
	trustPrepared bool
}

func (s *issuanceSession) publicCA(create bool) (*x509.Certificate, error) {
	if !s.publicChecked || (create && s.ca == nil && s.publicErr == nil) {
		found, err := s.root.loadCommandCA(create)
		s.publicChecked, s.publicErr = true, err
		s.roots = nil
		if found {
			s.ca = s.root.caCert
		}
	}
	return s.ca, s.publicErr
}

func (s *issuanceSession) verificationRoots() *x509.CertPool {
	if s.roots == nil {
		s.roots = x509.NewCertPool()
		s.roots.AddCert(s.ca)
	}
	return s.roots
}

func (s *issuanceSession) prepareSigning() (crypto.Signer, error) {
	if s.signer == nil {
		signer, err := s.root.loadCAKey()
		if err != nil {
			return nil, err
		}
		s.signer = signer
	}
	if !s.trustPrepared {
		if s.project {
			s.root.warnIfUntrusted(s.selection)
		} else if err := s.root.prepareTrust(s.selection); err != nil {
			return nil, err
		}
		s.trustPrepared = true
	}
	return s.signer, nil
}

func (s *issuanceSession) ensurePair(spec issuanceSpec, out certificateOutput) (pairDecision, error) {
	paths, err := s.root.inspectPairPaths(out, s.project)
	if err != nil {
		return pairDecision{}, err
	}
	pair, err := readExistingPair(paths)
	if err != nil {
		return pairDecision{}, err
	}
	if pair.leaf != nil {
		decision, err := s.assessPair(pair, &spec, false)
		if err != nil || decision.action == "reuse" {
			return decision, err
		}
	}

	unlock, err := lockPEMPair(paths)
	if err != nil {
		return pairDecision{}, err
	}
	defer unlock()
	if s.project {
		if _, err := s.root.inspectPairPaths(out, true); err != nil {
			return pairDecision{}, err
		}
	} else if s.root.issuer.certificate == nil {
		// An unrotated CA may have been initialized while waiting for the lock.
		s.ca, s.publicChecked = nil, false
	}
	// Another process might have issued while we waited for the locks.
	pair, err = readExistingPair(paths)
	if err != nil {
		return pairDecision{}, err
	}
	decision, err := s.assessPair(pair, &spec, true)
	if err != nil || decision.action == "reuse" {
		return decision, err
	}
	signer, err := s.prepareSigning()
	if err != nil {
		decision.reason = "signing_unavailable"
		return decision, err
	}
	out.file, out.keyFile = paths[0], paths[1]
	files, err := signedCertificateFiles(out, &spec.template, s.ca, signer, spec.ecdsa)
	if err == nil {
		err = writePEMPair(files, false)
	}
	if err != nil {
		decision.reason = "issuance_failed"
		return decision, err
	}
	return decision, nil
}

func lockPEMPair(paths []string) (func(), error) {
	return lockPEMOutputs(paths)
}

func lockPEMOutputs(paths []string) (func(), error) {
	return lockPEMOutputsContext(context.Background(), paths)
}

func lockPEMOutputsContext(ctx context.Context, paths []string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Acquire output directories in a stable order, including two directories
	// on different filesystems. Retain the lock files so every process opens
	// the same file even when another process is waiting.
	var dirs []string
	var infos []os.FileInfo
	for _, path := range paths {
		dir := filepath.Dir(path)
		if slices.ContainsFunc(dirs, func(other string) bool { return samePath(other, dir) }) {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("inspect certificate output directory %q: %w", dir, err)
		}
		// A mount can expose the same directory under a different spelling.
		if slices.ContainsFunc(infos, func(other os.FileInfo) bool { return os.SameFile(other, info) }) {
			continue
		}
		dirs, infos = append(dirs, dir), append(infos, info)
	}
	slices.SortFunc(dirs, func(a, b string) int {
		if order := cmp.Compare(strings.ToLower(a), strings.ToLower(b)); order != 0 {
			return order
		}
		return cmp.Compare(a, b)
	})
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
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
		locked, err := lock.TryLockContext(wait, 50*time.Millisecond)
		if !locked {
			unlock()
			if err != nil {
				return nil, fmt.Errorf("lock certificate outputs in %q: %w", dir, err)
			}
			return nil, fmt.Errorf("lock certificate outputs in %q: another process is updating them", dir)
		}
		locks = append(locks, lock)
	}
	if err := ctx.Err(); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

type existingPair struct {
	leaf   *x509.Certificate
	reason string
}

func readExistingPair(paths []string) (existingPair, error) {
	pair, reason, err := readPEMPair(paths)
	return existingPair{leaf: pair.Leaf, reason: reason}, err
}

func readPEMPair(paths []string) (tls.Certificate, string, error) {
	var data [2][]byte
	var found [2]bool
	for i, path := range paths {
		content, err := readBoundedRegularFile(path, maxPEMInputSize)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("read existing PEM %q: %w", path, err)
		}
		block, rest := pem.Decode(bytes.TrimSpace(content))
		if block != nil && len(bytes.TrimSpace(rest)) == 0 {
			data[i] = content
		}
		found[i] = true
	}
	switch {
	case !found[0] && !found[1]:
		return tls.Certificate{}, "pair_missing", nil
	case !found[0] || !found[1]:
		return tls.Certificate{}, "pair_incomplete", nil
	case data[0] == nil || data[1] == nil:
		return tls.Certificate{}, "pair_invalid", nil
	}
	pair, err := tls.X509KeyPair(data[0], data[1])
	if err != nil {
		return tls.Certificate{}, "pair_invalid", nil
	}
	if pair.Leaf == nil {
		// GODEBUG can disable tls.X509KeyPair's parsed certificate result.
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, "pair_invalid", nil
		}
	}
	return pair, "", nil
}

func certificateReuseReason(leaf, wanted, ca *x509.Certificate, roots *x509.CertPool, days int, ecdsaKey bool) string {
	if leaf == nil || leaf.IsCA {
		return "pair_invalid"
	}
	if !matchingSANs(leaf, wanted) {
		return "san_changed"
	}
	if leaf.KeyUsage != wanted.KeyUsage || len(leaf.UnknownExtKeyUsage) > 0 || !equalSet(leaf.ExtKeyUsage, wanted.ExtKeyUsage) {
		return "usage_changed"
	}
	switch key := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsaKey || key.Params().BitSize != 256 {
			return "key_type_changed"
		}
	case *rsa.PublicKey:
		if ecdsaKey || key.N.BitLen() < 2048 {
			return "key_type_changed"
		}
	default:
		return "key_type_changed"
	}
	now := wanted.NotBefore
	if now.Before(leaf.NotBefore) {
		return "not_yet_valid"
	}
	if !now.Before(leaf.NotAfter) {
		return "expired"
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		if !bytes.Equal(leaf.RawIssuer, ca.RawSubject) || leaf.CheckSignatureFrom(ca) != nil {
			return "signer_changed"
		}
		return "pair_invalid"
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if leaf.NotAfter.After(ca.NotAfter) || (days > 0 && lifetime > time.Duration(days)*certificateDay) {
		return "lifetime_changed"
	}
	if !now.Before(renewalWindowStart(leaf)) && wanted.NotAfter.After(leaf.NotAfter) {
		return "renewal_due"
	}
	return "valid_pair"
}

func renewalWindowStart(leaf *x509.Certificate) time.Time {
	// Short certificates get a proportionally shorter renewal window.
	window := min(30*certificateDay, leaf.NotAfter.Sub(leaf.NotBefore)/10)
	return leaf.NotAfter.Add(-window)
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
