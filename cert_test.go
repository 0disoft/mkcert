package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssuanceRejectsCAKeyUsageThatDisallowsSigning(t *testing.T) {
	dir, caDir := setupIssuance(t)
	now := time.Now()
	writePolicyCA(t, caDir, now.Add(-time.Hour), now.Add(time.Hour))
	ca := &mkcert{CAROOT: caDir}
	signer, err := ca.loadSigningCA(false)
	if err != nil {
		t.Fatal(err)
	}
	ca.caCert.KeyUsage = x509.KeyUsageDigitalSignature
	cert, err := x509.CreateCertificate(rand.Reader, ca.caCert, ca.caCert, ca.caCert.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	if err := os.WriteFile(filepath.Join(caDir, rootName), publicPEM, 0644); err != nil {
		t.Fatal(err)
	}

	csr := writeTestCSR(t, dir, &x509.CertificateRequest{DNSNames: []string{"localhost"}})
	for _, tc := range []struct {
		name   string
		csr    string
		action commandAction
		args   []string
	}{
		{name: "ordinary", action: commandIssue, args: []string{"localhost"}},
		{name: "CSR", action: commandIssue, csr: csr},
		{name: "ensure", action: commandEnsure, args: []string{"localhost"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &mkcert{ecdsa: true, csrPath: tc.csr, certFile: filepath.Join(dir, "leaf.pem")}
			if tc.csr == "" {
				m.keyFile = filepath.Join(dir, "leaf-key.pem")
			}
			if err := m.run(tc.action, tc.args); err == nil || !strings.Contains(err.Error(), "key usage does not allow certificate signing") {
				t.Fatalf("expected issuer key usage error, got %v", err)
			}
			for _, path := range []string{m.certFile, m.keyFile} {
				if path == "" {
					continue
				}
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected leaf output %s: %v", path, err)
				}
			}
		})
	}
	var exported bytes.Buffer
	if err := (&mkcert{}).execute(commandExportCA, nil, &exported); err != nil || !bytes.Equal(exported.Bytes(), publicPEM) {
		t.Fatalf("public CA export changed: %v", err)
	}
}
