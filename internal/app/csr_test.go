package app

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/testutil"
)

func TestInvalidCSRSignaturePreventsIssuance(t *testing.T) {
	dir, caDir := setupIssuance(t)
	csrPath := writeTestCSR(t, dir, &x509.CertificateRequest{DNSNames: []string{"localhost"}})
	block, _ := pem.Decode(testutil.ReadFile(t, csrPath))
	if block == nil {
		t.Fatal("could not decode the test CSR")
	}
	// The last byte belongs to the signature BIT STRING, outside the signed request body.
	block.Bytes[len(block.Bytes)-1] ^= 1
	tampered, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("fixture must remain a parseable CSR: %v", err)
	}
	if err := tampered.CheckSignature(); err == nil {
		t.Fatal("fixture must have an invalid signature")
	}
	if err := os.WriteFile(csrPath, pem.EncodeToMemory(block), 0644); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "leaf.pem")
	err = (&mkcert{installMode: true, csrPath: csrPath, certFile: certFile, ecdsa: true}).run(commandIssue, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid CSR signature") {
		t.Fatalf("expected signature rejection, got %v", err)
	}
	for _, path := range []string{caDir, certFile} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid CSR changed %q: %v", path, err)
		}
	}
}

func TestCSRInputSizeLimitPrecedesIssuance(t *testing.T) {
	dir, caDir := setupIssuance(t)
	csr := writeTestCSR(t, dir, &x509.CertificateRequest{DNSNames: []string{"localhost"}})
	original := testutil.ReadFile(t, csr)
	atLimit := append(original, bytes.Repeat([]byte("\n"), maxCSRPEMBytes-len(original))...)
	if err := os.WriteFile(csr, atLimit, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCSR(csr); err != nil {
		t.Fatalf("valid CSR at the size limit: %v", err)
	}
	if err := os.WriteFile(csr, append(atLimit, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "leaf.pem")
	err := (&mkcert{installMode: true, csrPath: csr, certFile: certFile}).run(commandIssue, nil)
	if err == nil || !strings.Contains(err.Error(), "PEM input exceeds") {
		t.Fatalf("oversize CSR did not fail at the input boundary: %v", err)
	}
	for _, path := range []string{caDir, certFile} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("oversize CSR changed %q: %v", path, err)
		}
	}
}
