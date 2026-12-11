package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestLeafValidityPolicy(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		days int
		ca   *x509.Certificate
		want time.Time
	}{
		{"default", 0, &x509.Certificate{NotAfter: now.AddDate(3, 0, 0)}, time.Date(2029, 3, 7, 10, 0, 0, 0, time.UTC)},
		{"short requested lifetime", 7, &x509.Certificate{NotAfter: now.AddDate(3, 0, 0)}, now.AddDate(0, 0, 7)},
		{"CA caps requested lifetime", 7, &x509.Certificate{NotAfter: now.Add(2 * time.Hour)}, now.Add(2 * time.Hour)},
		{"CA caps default lifetime", 0, &x509.Certificate{NotAfter: now.Add(2 * time.Hour)}, now.Add(2 * time.Hour)},
		{"expired CA", 0, &x509.Certificate{NotAfter: now}, time.Time{}},
		{"future CA", 1, &x509.Certificate{NotBefore: now.Add(time.Hour), NotAfter: now.AddDate(3, 0, 0)}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tpl := &x509.Certificate{}
			err := setLeafValidity(tpl, tc.ca, now, tc.days)
			if tc.want.IsZero() {
				if err == nil {
					t.Fatal("accepted unusable CA")
				}
				return
			}
			if err != nil || !tpl.NotBefore.Equal(now) || !tpl.NotAfter.Equal(tc.want) {
				t.Fatalf("validity = %v through %v, want %v through %v: %v", tpl.NotBefore, tpl.NotAfter, now, tc.want, err)
			}
		})
	}
}

func writePolicyCA(t *testing.T, path string, start, expiry time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(17), Subject: pkix.Name{CommonName: "Policy test CA"},
		NotBefore: start, NotAfter: expiry, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeFiles([]outputFile{
		{path: filepath.Join(path, rootName), data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), mode: 0644},
		{path: filepath.Join(path, rootKeyName), data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), mode: 0600},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDaysIsSharedByPEMAndCSR(t *testing.T) {
	dir, root := setupIssuance(t)
	now := time.Now().Truncate(time.Second)
	expiry := now.Add(48*time.Hour + time.Minute)
	writePolicyCA(t, root, now.Add(-time.Hour), expiry)

	normalCert := filepath.Join(dir, "normal.pem")
	normal := &mkcert{days: 1, ecdsa: true, certFile: normalCert, keyFile: filepath.Join(dir, "normal-key.pem")}
	if err := normal.run(commandIssue, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	leaf := readCertificate(t, normalCert)
	if leaf.NotAfter.Sub(leaf.NotBefore) != 24*time.Hour {
		t.Fatalf("ordinary -days duration = %s", leaf.NotAfter.Sub(leaf.NotBefore))
	}
	csr := writeTestCSR(t, dir, &x509.CertificateRequest{DNSNames: []string{"localhost"}})
	csrCert := filepath.Join(dir, "from-csr.pem")
	if err := (&mkcert{certFile: csrCert, csrPath: csr, days: 3}).run(commandIssue, nil); err != nil {
		t.Fatal(err)
	}
	leaf = readCertificate(t, csrCert)
	if !leaf.NotAfter.Equal(expiry) {
		t.Fatalf("CSR exceeded CA expiration: %s, want %s", leaf.NotAfter, expiry)
	}
	verifyLeaf(t, readCertificate(t, filepath.Join(root, rootName)), leaf, "localhost", x509.ExtKeyUsageServerAuth)
}

func TestEnsureReusesAndRenewsPEMPairs(t *testing.T) {
	dir, root := setupIssuance(t)
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	ensure := func(want string, days int, client bool, names ...string) {
		t.Helper()
		var jsonOutput bytes.Buffer
		m := &mkcert{jsonOutput: true, days: days, client: client, ecdsa: true, certFile: certFile, keyFile: keyFile}
		if err := m.execute(commandEnsure, names, &jsonOutput); err != nil {
			t.Fatal(err)
		}
		var report ensureReport
		if err := json.Unmarshal(jsonOutput.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.Action != want || report.SchemaVersion != 1 || report.CertFile != certFile || report.KeyFile != keyFile ||
			!report.NotAfter.Equal(readCertificate(t, certFile).NotAfter) {
			t.Fatalf("unexpected ensure JSON: %s", jsonOutput.String())
		}
	}
	ensure("created", 5, false, "Localhost", "::1", "example.org")
	firstCert, firstKey := readTestFile(t, certFile), readTestFile(t, keyFile)
	savedCAKey := filepath.Join(root, "backup-key")
	if err := os.Rename(filepath.Join(root, rootKeyName), savedCAKey); err != nil {
		t.Fatal(err)
	}
	// The reusable path works with a public-only CA and doesn't rewrite the pair.
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, path := range []string{certFile, keyFile} {
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	ensure("reused", 5, false, "example.org", "0:0:0:0:0:0:0:1", "localhost", "localhost")
	for _, path := range []string{certFile, keyFile} {
		info, err := os.Stat(path)
		if err != nil || !info.ModTime().Equal(stamp) {
			t.Fatalf("reused file was modified: %s: %v", path, err)
		}
	}
	if !bytes.Equal(firstCert, readTestFile(t, certFile)) || !bytes.Equal(firstKey, readTestFile(t, keyFile)) {
		t.Fatal("reused PEM pair was replaced")
	}
	if err := os.Rename(savedCAKey, filepath.Join(root, rootKeyName)); err != nil {
		t.Fatal(err)
	}
	ensure("renewed", 5, true, "localhost", "::1", "example.org")
	ensure("renewed", 1, true, "localhost", "::1", "example.org")
	ensure("renewed", 1, true, "localhost", "example.org")
	if err := os.WriteFile(keyFile, firstKey, 0600); err != nil {
		t.Fatal(err)
	}
	ensure("renewed", 1, true, "localhost", "example.org")
	t.Setenv("CAROOT", filepath.Join(dir, "different-ca"))
	ensure("renewed", 1, true, "localhost", "example.org")
	if err := os.Remove(certFile); err != nil {
		t.Fatal(err)
	}
	ensure("renewed", 1, true, "localhost", "example.org")
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureRenewsAfterKeyAlgorithmChange(t *testing.T) {
	dir, caDir := setupIssuance(t)
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	ensure := func(ecdsaKey bool, action string, algorithm x509.PublicKeyAlgorithm) *x509.Certificate {
		t.Helper()
		var output bytes.Buffer
		m := &mkcert{jsonOutput: true, ecdsa: ecdsaKey, days: 5, certFile: certFile, keyFile: keyFile}
		if err := m.execute(commandEnsure, []string{"localhost"}, &output); err != nil {
			t.Fatal(err)
		}
		var report ensureReport
		if err := json.Unmarshal(output.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.Action != action {
			t.Fatalf("ensure reported %q, want %q", report.Action, action)
		}
		if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
			t.Fatal(err)
		}
		leaf := readCertificate(t, certFile)
		if leaf.PublicKeyAlgorithm != algorithm {
			t.Fatalf("ensure %q produced %v, want %v", action, leaf.PublicKeyAlgorithm, algorithm)
		}
		return leaf
	}

	ensure(true, "created", x509.ECDSA)
	root := readCertificate(t, filepath.Join(caDir, rootName))
	renewed := ensure(false, "renewed", x509.RSA)
	verifyLeaf(t, root, renewed, "localhost", x509.ExtKeyUsageServerAuth)
	reused := ensure(false, "reused", x509.RSA)
	if !bytes.Equal(reused.Raw, renewed.Raw) {
		t.Fatal("reusing the new RSA pair changed the certificate")
	}
}

func TestEnsureRenewsNearExpiryWithFixedClock(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	caDir := filepath.Join(t.TempDir(), "ca")
	writePolicyCA(t, caDir, now.AddDate(0, 0, -30), now.AddDate(0, 0, 10))
	m := &mkcert{CAROOT: caDir, ecdsa: true, days: 7}
	signer, err := m.loadSigningCA(false)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(start, end time.Time) *x509.Certificate {
		t.Helper()
		tpl, _, err := m.leafTemplate([]string{"localhost"})
		if err != nil {
			t.Fatal(err)
		}
		tpl.NotBefore, tpl.NotAfter, tpl.SerialNumber = start, end, big.NewInt(123)
		key, err := generateKey(m.ecdsa, false)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	wanted, _, err := m.leafTemplate([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	leaf := sign(now.AddDate(0, 0, -7).Add(time.Hour), now.Add(time.Hour))
	if err := setLeafValidity(wanted, m.caCert, now, m.days); err != nil {
		t.Fatal(err)
	}
	issuer := issuanceSession{ca: m.caCert}
	if reason := certificateReuseReason(leaf, wanted, m.caCert, issuer.verificationRoots(), m.days, true); reason != "renewal_due" {
		t.Fatalf("near-expiry certificate: got %q, want renewal_due", reason)
	}
	capped := sign(m.caCert.NotAfter.AddDate(0, 0, -7), m.caCert.NotAfter)
	if err := setLeafValidity(wanted, m.caCert, m.caCert.NotAfter.Add(-time.Hour), m.days); err != nil {
		t.Fatal(err)
	}
	if reason := certificateReuseReason(capped, wanted, m.caCert, issuer.verificationRoots(), m.days, true); reason != "valid_pair" {
		t.Fatalf("certificate capped by its CA: got %q, want valid_pair", reason)
	}
}

func TestConcurrentEnsureAgreesOnFirstPair(t *testing.T) {
	dir, _ := setupIssuance(t)
	privateDir := filepath.Join(dir, "private")
	if err := os.Mkdir(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(privateDir, "key.pem")
	const requests = 8
	results := make(chan string, requests)
	var workers sync.WaitGroup
	for i := 0; i < requests; i++ {
		workers.Go(func() {
			var output bytes.Buffer
			m := &mkcert{jsonOutput: true, ecdsa: true, certFile: cert, keyFile: key}
			if err := m.execute(commandEnsure, []string{"localhost"}, &output); err != nil {
				results <- err.Error()
				return
			}
			var report ensureReport
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				results <- err.Error()
				return
			}
			results <- report.Action
		})
	}
	workers.Wait()
	close(results)
	counts := make(map[string]int)
	for action := range results {
		counts[action]++
	}
	if counts["created"] != 1 || counts["reused"] != requests-1 {
		t.Fatalf("unexpected concurrent outcomes: %v", counts)
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatal(err)
	}
}

func TestExportCAPublicOnly(t *testing.T) {
	dir, root := setupIssuance(t)
	var stdout bytes.Buffer
	m := &mkcert{}
	if err := m.execute(commandExportCA, nil, &stdout); err == nil || stdout.Len() != 0 {
		t.Fatalf("empty CAROOT export = %q, %v", stdout.String(), err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("export created CAROOT: %v", err)
	}
	now := time.Now()
	writePolicyCA(t, root, now.Add(-time.Hour), now.Add(time.Hour))
	caPath, keyPath := filepath.Join(root, rootName), filepath.Join(root, rootKeyName)
	public, private := readTestFile(t, caPath), readTestFile(t, keyPath)
	if err := os.WriteFile(caPath, append(bytes.Clone(public), private...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRUST_STORES", "irrelevant-to-export")
	if err := m.execute(commandExportCA, nil, &stdout); err != nil || !bytes.Equal(stdout.Bytes(), public) {
		t.Fatalf("public-only export: %q, %v", stdout.String(), err)
	}
	stdout.Reset()
	dest := filepath.Join(dir, "ca-for-tests.pem")
	if err := (&mkcert{certFile: dest}).execute(commandExportCA, nil, &stdout); err != nil || stdout.Len() != 0 ||
		!bytes.Equal(readTestFile(t, dest), public) {
		t.Fatalf("export to file: stdout=%q, %v", stdout.String(), err)
	}
	if err := (&mkcert{certFile: keyPath}).execute(commandExportCA, nil, &stdout); err == nil {
		t.Fatal("export did not protect the reserved root key path")
	}
}

func TestEnsureRejectsUnsupportedOutputsBeforeCA(t *testing.T) {
	dir, root := setupIssuance(t)
	combined := filepath.Join(dir, "combined.pem")
	for i, options := range [][]string{
		{"-pkcs12"},
		{"-cert-file", combined, "-key-file", combined},
		{"-days", strconv.Itoa(maxLeafDays + 1)},
	} {
		args := append([]string{"-ensure"}, options...)
		if _, err := runProjectCLI(append(args, "localhost")...); err == nil {
			t.Fatalf("invalid request %d succeeded", i)
		}
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid request created a CA: %v", err)
	}
}
