package main

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifyTLSAfterCARotationAndServerReload(t *testing.T) {
	dir, oldDir := setupIssuance(t)
	config := filepath.Join(dir, "project.json")
	writeTestProject(t, config, projectConfig{SchemaVersion: 1, Entries: []projectEntry{
		{ID: "app", Names: []string{"127.0.0.1"}, ECDSA: true, CertFile: "app.pem", KeyFile: "app-key.pem"},
	}})
	certFile, keyFile := filepath.Join(dir, "app.pem"), filepath.Join(dir, "app-key.pem")
	issue := func() *tls.Certificate {
		t.Helper()
		if _, err := runProjectCLI("-config", config, "-entry", "app"); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		return &pair
	}
	oldLeaf := issue()
	var served atomic.Pointer[tls.Certificate]
	served.Store(oldLeaf)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Listener = tls.NewListener(server.Listener, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return served.Load(), nil
	}})
	server.Start()
	t.Cleanup(server.Close)
	verify := func(want string) tlsVerificationReport {
		t.Helper()
		raw, err := runProjectCLI("-verify-tls", server.Listener.Addr().String(), "-config", config, "-entry", "app", "-json")
		if (err == nil) != (want == "ready") {
			t.Fatalf("TLS check returned %v: %s", err, raw)
		}
		var report tlsVerificationReport
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		if report.SchemaVersion != 1 || report.ReasonCode != want || report.ProjectID != "app" ||
			report.ServerName != "127.0.0.1" || (report.Status == "verified") != (want == "ready") {
			t.Fatalf("unexpected verification: %s", raw)
		}
		return report
	}
	initial := verify("ready")
	oldRoot, err := rotationCA(oldDir, "", false, true)
	if err != nil {
		t.Fatal(err)
	}
	nextRoot, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, oldDir, fingerprint(oldRoot.Raw), filepath.Dir(nextFile), fingerprint(nextRoot.Raw))
	state.Phase = "active"
	if err := state.save(); err != nil {
		t.Fatal(err)
	}

	firstNewLeaf := issue()
	// Reissue a different leaf under the same new CA.
	if err := os.Remove(certFile); err != nil {
		t.Fatal(err)
	}
	nextLeaf := issue()
	stale := verify("chain_untrusted")
	nextSHA := fingerprint(nextLeaf.Certificate[0])
	if stale.ExpectedCA != state.NextSHA || stale.ServerSHA256 != initial.ServerSHA256 ||
		stale.ProjectSHA256 != nextSHA || stale.NotAfter == nil {
		t.Fatalf("missing fingerprints after CA cutover: %+v", stale)
	}
	served.Store(firstNewLeaf)
	if mismatch := verify("certificate_mismatch"); mismatch.ServerSHA256 != fingerprint(firstNewLeaf.Certificate[0]) {
		t.Fatalf("unexpected mismatched certificate: %+v", mismatch)
	}
	served.Store(nextLeaf)
	for _, path := range []string{keyFile, filepath.Join(state.NextDir, rootKeyName)} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	current := verify("ready")
	if current.ServerSHA256 != nextSHA || current.ProjectSHA256 != nextSHA || current.ExpectedCA != state.NextSHA {
		t.Fatalf("unexpected verification after reload: %+v", current)
	}
}

func TestVerifyTLSHostnameValidityAndDeadline(t *testing.T) {
	_, dir := setupIssuance(t)
	now := time.Now()
	writePolicyCA(t, dir, now.Add(-24*time.Hour), now.Add(24*time.Hour))
	root := &mkcert{CAROOT: dir}
	signer, err := root.loadSigningCA(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ip   net.IP
		end  time.Time
	}{
		{"hostname_mismatch", net.IPv4(127, 0, 0, 2), now.Add(time.Hour)},
		{"certificate_time_invalid", net.IPv4(127, 0, 0, 1), now.Add(-time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leafKey, err := (&mkcert{ecdsa: true}).generateKey(false)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(42), NotBefore: now.Add(-2 * time.Hour), NotAfter: tc.end,
				IPAddresses: []net.IP{tc.ip}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, template, root.caCert, leafKey.Public(), signer)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leafKey}}}
			server.StartTLS()
			t.Cleanup(server.Close)
			assertTLSFailure(t, server.Listener.Addr().String(), "5s", tc.name)
		})
	}
	// Let TCP accept the connection in the kernel without completing TLS.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	assertTLSFailure(t, listener.Addr().String(), "50ms", "timeout")
}

func assertTLSFailure(t *testing.T, endpoint, timeout, reason string) {
	t.Helper()
	raw, runErr := runProjectCLI("-verify-tls", endpoint, "-timeout", timeout, "-json")
	var report tlsVerificationReport
	if err := json.Unmarshal(raw, &report); err != nil || runErr == nil || report.Status != "failed" || report.ReasonCode != reason {
		t.Fatalf("expected %s, got %s, run error %v, JSON error %v", reason, raw, runErr, err)
	}
}

func TestParseTLSEndpoint(t *testing.T) {
	for input, want := range map[string]tlsEndpoint{
		"localhost:443":     {"localhost:443", "localhost"},
		"bücher.test.:8443": {"xn--bcher-kva.test.:8443", "xn--bcher-kva.test"},
		"[::1]:443":         {"[::1]:443", "::1"},
		"[fe80::1%en0]:443": {"[fe80::1%en0]:443", "fe80::1"},
	} {
		if got, err := parseTLSEndpoint(input); err != nil || got != want {
			t.Fatalf("%s = %+v (%v), want %+v", input, got, err, want)
		}
	}
	for _, input := range []string{"https://localhost:443", "localhost", ":443", "localhost:0", "localhost:https",
		"localhost:65536", "localhost:0443/path", "*.test:443", "::1:443", "web..test:443"} {
		if got, err := parseTLSEndpoint(input); err == nil {
			t.Fatalf("accepted %q as %+v", input, got)
		}
	}
}
