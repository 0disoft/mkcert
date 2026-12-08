package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestURISANPasswordsAreRejectedWithoutEcho(t *testing.T) {
	dir, caDir := setupIssuance(t)
	const password = "test-only-password-marker"
	address := "https://fixture:" + password + "@localhost/service"
	malformed := "https://fixture:" + password + "@localhost/%gg"
	uri, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, m *mkcert, args []string, want string) {
		t.Helper()
		err := m.run(commandIssue, args)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), password) {
			t.Fatal("expected a URI SAN error without the supplied password")
		}
		if _, err := os.Stat(caDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid URI input changed CA state: %v", err)
		}
		if _, err := os.Stat(m.certFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid URI input created a certificate: %v", err)
		}
	}

	t.Run("CLI URI", func(t *testing.T) {
		m := &mkcert{ecdsa: true, certFile: filepath.Join(dir, "cli.pem")}
		check(t, m, []string{address}, "URI SAN must not contain a password")
		check(t, m, []string{malformed}, "invalid URI SAN")
	})
	t.Run("CSR URI", func(t *testing.T) {
		csr := writeTestCSR(t, dir, &x509.CertificateRequest{URIs: []*url.URL{uri}})
		check(t, &mkcert{csrPath: csr, certFile: filepath.Join(dir, "csr.pem")}, nil, "URI SAN must not contain a password")
	})
	t.Run("malformed CSR URI", func(t *testing.T) {
		sanDER := encodeTestASN1(t, []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(malformed)}})
		csr := writeTestCSR(t, dir, &x509.CertificateRequest{ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanDER},
		}})
		check(t, &mkcert{csrPath: csr, certFile: filepath.Join(dir, "malformed-csr.pem")}, nil, "invalid URI SAN")
	})
}

func TestPasswordlessURIStillAccepted(t *testing.T) {
	address := "spiffe://localhost/workload"
	tpl, _, err := (&mkcert{}).leafTemplate([]string{address})
	if err != nil || len(tpl.URIs) != 1 || tpl.URIs[0].String() != address {
		t.Fatalf("passwordless CLI URI was rejected: %v", err)
	}
	file := writeTestCSR(t, t.TempDir(), &x509.CertificateRequest{URIs: tpl.URIs})
	csr, _, err := readCSR(file)
	if err != nil || len(csr.URIs) != 1 || csr.URIs[0].String() != address {
		t.Fatalf("passwordless CSR URI was rejected: %v", err)
	}
}
