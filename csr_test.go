package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCSRInputSizeLimitPrecedesIssuance(t *testing.T) {
	dir, caDir := setupIssuance(t)
	csr := writeTestCSR(t, dir, &x509.CertificateRequest{DNSNames: []string{"localhost"}})
	original := readTestFile(t, csr)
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
	err := (&mkcert{installMode: true, csrPath: csr, certFile: certFile}).run(nil)
	if err == nil || !strings.Contains(err.Error(), "PEM input exceeds") {
		t.Fatalf("oversize CSR did not fail at the input boundary: %v", err)
	}
	for _, path := range []string{caDir, certFile} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("oversize CSR changed %q: %v", path, err)
		}
	}
}
