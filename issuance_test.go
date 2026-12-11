package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func setupIssuance(t *testing.T) (dir, ca string) {
	t.Helper()
	dir = t.TempDir()
	ca = filepath.Join(dir, "ca")
	t.Setenv("CAROOT", ca)
	t.Setenv("TRUST_STORES", "none")
	return dir, ca
}

func (m *mkcert) run(action commandAction, args []string) error {
	return m.execute(action, args, os.Stdout)
}

func TestReadOnlyAndInvalidRequestsDoNotCreateCA(t *testing.T) {
	dir, ca := setupIssuance(t)
	for _, tc := range []struct {
		name   string
		action commandAction
		m      mkcert
		args   []string
		fail   bool
	}{
		{name: "empty uninstall", action: commandUninstall},
		{name: "invalid host", action: commandIssue, args: []string{"invalid domain"}, fail: true},
		{name: "non-ASCII email SAN", action: commandIssue, args: []string{"caf\u00e9@example.com"}, fail: true},
		{name: "unreadable CSR with install", action: commandIssue, m: mkcert{installMode: true, csrPath: filepath.Join(dir, "absent.csr")}, fail: true},
		{name: "missing output directory", action: commandIssue, m: mkcert{certFile: filepath.Join(dir, "absent", "cert.pem")}, args: []string{"localhost"}, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.m.run(tc.action, tc.args)
			if (err != nil) != tc.fail {
				t.Fatalf("error = %v, want failure: %v", err, tc.fail)
			}
			if _, err := os.Stat(ca); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("CAROOT unexpectedly exists or could not be inspected: %v", err)
			}
		})
	}
}

func TestCAInitializationIsSerialized(t *testing.T) {
	caroot := filepath.Join(t.TempDir(), "ca")
	const requests = 8
	type result struct {
		cert []byte
		err  error
	}
	results := make(chan result, requests)
	var workers sync.WaitGroup
	for range requests {
		workers.Go(func() {
			m := &mkcert{CAROOT: caroot, ecdsa: true}
			_, err := m.loadSigningCA(true)
			if err != nil {
				results <- result{err: err}
				return
			}
			results <- result{cert: m.caCert.Raw}
		})
	}
	workers.Wait()
	close(results)
	ca := readCertificate(t, filepath.Join(caroot, rootName))
	for result := range results {
		if result.err != nil || !bytes.Equal(ca.Raw, result.cert) {
			t.Fatalf("concurrent request did not load the same CA: %v", result.err)
		}
	}
}

func TestPartialCAROOTPreservesKey(t *testing.T) {
	caroot := t.TempDir()
	m := &mkcert{CAROOT: caroot, ecdsa: true}
	if _, err := m.loadSigningCA(true); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(caroot, rootKeyName)
	key := readTestFile(t, keyPath)
	if err := os.Remove(filepath.Join(caroot, rootName)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.loadSigningCA(true); err == nil || !strings.Contains(err.Error(), "incomplete CA") {
		t.Fatalf("loadSigningCA error = %v, want an incomplete-CA error", err)
	}
	if !bytes.Equal(readTestFile(t, keyPath), key) {
		t.Fatal("incomplete CA lost its original key")
	}
}

func TestExistingCAKeyIsRequiredOnlyForIssuance(t *testing.T) {
	m := &mkcert{CAROOT: t.TempDir(), ecdsa: true}
	other := &mkcert{CAROOT: t.TempDir(), ecdsa: true}
	for _, ca := range []*mkcert{m, other} {
		if _, err := ca.loadSigningCA(true); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(m.CAROOT, rootKeyName)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if found, err := m.loadPublicCA(true); !found || err != nil {
		t.Fatalf("public-only CA is unusable: %v", err)
	}
	if _, err := m.loadSigningCA(true); err == nil || !strings.Contains(err.Error(), "without "+rootKeyName) {
		t.Fatalf("error = %v, want a missing-key error", err)
	}
	if err := os.WriteFile(key, readTestFile(t, filepath.Join(other.CAROOT, rootKeyName)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.loadSigningCA(true); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("error = %v, want a mismatched-key error", err)
	}
}

func TestPEMAndPKCS12Issuance(t *testing.T) {
	dir, ca := setupIssuance(t)
	hosts := []string{"localhost", "127.0.0.1"}
	certPath, keyPath := filepath.Join(dir, "localhost.pem"), filepath.Join(dir, "localhost-key.pem")
	m := &mkcert{certFile: certPath, keyFile: keyPath, ecdsa: true}
	if err := m.run(commandIssue, hosts); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	root := readCertificate(t, filepath.Join(ca, rootName))
	verifyLeaf(t, root, readCertificate(t, certPath), "127.0.0.1", x509.ExtKeyUsageServerAuth)

	combined := filepath.Join(dir, "combined.pem")
	m = &mkcert{certFile: combined, keyFile: combined, ecdsa: true}
	if err := m.run(commandIssue, hosts); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(combined, combined); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "legacy.p12")
	if err := os.WriteFile(bundle, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	m = &mkcert{pkcs12: true, p12File: bundle}
	if err := m.run(commandIssue, hosts); err != nil {
		t.Fatal(err)
	}
	privateKey, leaf, chain, err := pkcs12.DecodeChain(readTestFile(t, bundle), "changeit")
	if err != nil || privateKey == nil || len(chain) != 1 || !bytes.Equal(chain[0].Raw, root.Raw) {
		t.Fatalf("unexpected PKCS#12 bundle: %v", err)
	}
	verifyLeaf(t, root, leaf, "localhost", x509.ExtKeyUsageServerAuth)
	if runtime.GOOS != "windows" {
		for _, path := range []string{keyPath, combined, bundle, filepath.Join(ca, rootKeyName)} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0077 != 0 {
				t.Fatalf("%s has permissions %o", filepath.Base(path), info.Mode().Perm())
			}
		}
	}
}

func TestInstallAndCSRCommandIssuesValidatedLeaf(t *testing.T) {
	dir, ca := setupIssuance(t)
	req := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: "ignored.example.test"},
		DNSNames:    []string{"app.example.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{2, 5, 29, 37},
			Value: encodeTestASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 2}}),
		}},
	}
	requestPath := writeTestCSR(t, dir, req)
	m := &mkcert{installMode: true, csrPath: requestPath, certFile: filepath.Join(dir, "from-csr.pem")}
	if err := m.run(commandIssue, nil); err != nil {
		t.Fatal(err)
	}
	leaf := readCertificate(t, m.certFile)
	block, _ := pem.Decode(readTestFile(t, requestPath))
	if block == nil {
		t.Fatal("could not decode the test CSR")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, request.RawSubjectPublicKeyInfo) {
		t.Fatal("issued certificate did not retain the CSR public key")
	}
	verifyLeaf(t, readCertificate(t, filepath.Join(ca, rootName)), leaf, "app.example.test", x509.ExtKeyUsageClientAuth)
	if leaf.IsCA || len(leaf.DNSNames) != 1 || len(leaf.IPAddresses) != 1 || len(leaf.ExtKeyUsage) != 1 {
		t.Fatalf("unexpected issued CSR extension set: %+v", leaf)
	}
}

func TestCSRAndOutputValidationBeforeCAInitialization(t *testing.T) {
	dir, ca := setupIssuance(t)
	request := &x509.CertificateRequest{DNSNames: []string{"localhost"}}
	csr := writeTestCSR(t, dir, request)
	for _, path := range []string{csr, filepath.Join(ca, rootKeyName), filepath.Join(ca, "ROOTCA-KEY.PEM")} {
		m := &mkcert{csrPath: csr, certFile: path}
		if err := m.run(commandIssue, nil); err == nil || !strings.Contains(err.Error(), "would replace") {
			t.Fatalf("error = %v for %q, want a reserved output path error", err, path)
		}
	}
	request.ExtraExtensions = []pkix.Extension{{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
		Critical: true,
		Value:    encodeTestASN1(t, struct{ IsCA bool }{true}),
	}}
	csr = writeTestCSR(t, dir, request)
	m := &mkcert{csrPath: csr, installMode: true}
	if err := m.run(commandIssue, nil); err == nil || !strings.Contains(err.Error(), "end-entity") {
		t.Fatalf("error = %v, want an end-entity policy error", err)
	}
	if _, err := os.Stat(ca); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CAROOT unexpectedly exists or could not be inspected: %v", err)
	}
}

func TestWriteFilesStagesAllOutputsBeforeReplacing(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(first, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	err := writeFiles([]outputFile{
		{path: first, data: []byte("replacement"), mode: 0644},
		{path: filepath.Join(dir, "absent", "key.pem"), data: []byte("key"), mode: 0600},
	})
	if err == nil || string(readTestFile(t, first)) != "original" {
		t.Fatalf("invalid output should leave the original file intact: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected staged files: %v, %v", entries, err)
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func readCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(readTestFile(t, path))
	if block == nil {
		t.Fatalf("invalid PEM in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func verifyLeaf(t *testing.T, root, leaf *x509.Certificate, name string, usage x509.ExtKeyUsage) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		t.Fatal(err)
	}
}

func writeTestCSR(t *testing.T, dir string, req *x509.CertificateRequest) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, req, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "request.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func encodeTestASN1(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
