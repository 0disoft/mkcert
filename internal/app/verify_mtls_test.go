package app

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/testutil"
	"filippo.io/mkcert/internal/verification"
)

func TestProjectMTLSRequiresAuthenticatedPeerRejection(t *testing.T) {
	for _, tc := range []struct {
		name, status, reason string
		version              uint16
		auth                 tls.ClientAuthType
		disconnect           bool
	}{
		{"required TLS 1.2", "rejected", "ready", tls.VersionTLS12, tls.RequireAndVerifyClientCert, false},
		{"required TLS 1.3", "rejected", "ready", tls.VersionTLS13, tls.RequireAndVerifyClientCert, false},
		{"application denies optional TLS", "accepted", "client_certificate_optional", tls.VersionTLS13, tls.VerifyClientCertIfGiven, false},
		{"connection drops", "unconfirmed", "client_certificate_rejection_unconfirmed", tls.VersionTLS13, tls.RequireAndVerifyClientCert, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeMTLSFixture(t)
			var listener net.Listener
			listening := make(chan struct{})
			server := f.serve(t, &tls.Config{MinVersion: tc.version, MaxVersion: tc.version, ClientAuth: tc.auth},
				func(w http.ResponseWriter, r *http.Request) {
					if tc.disconnect {
						<-listening
						_ = listener.Close()
					}
					if len(r.TLS.PeerCertificates) == 0 {
						w.WriteHeader(http.StatusForbidden)
					} else {
						w.WriteHeader(http.StatusNoContent)
					}
				})
			listener = server.Listener
			close(listening)
			f.pointTo(t, server, "/ready")
			result := verifyMTLSResult(t, f.configPath, tc.reason, "-mtls", "-require-client-cert")
			if result.WithoutClientCertificate == nil || result.WithoutClientCertificate.Status != tc.status ||
				result.HTTPStatus != http.StatusNoContent {
				t.Fatalf("unexpected strict mTLS result: %+v", result)
			}
		})
	}
}

type mtlsFixture struct {
	dir, ca, configPath string
	config              projectConfig
	root                *x509.Certificate
	server, client      tls.Certificate
}

func makeMTLSFixture(t *testing.T) mtlsFixture {
	t.Helper()
	dir, ca := setupIssuance(t)
	if _, err := runProjectCLI("-install", "-ecdsa"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 3, Entries: []projectEntry{
		{ID: "web", Names: []string{"localhost"}, ECDSA: true, CertFile: "web.pem", KeyFile: "web-key.pem"},
		{ID: "operator", Names: []string{"operator.dev.test"}, Client: true, ECDSA: true, CertFile: "client.pem", KeyFile: "client-key.pem"},
	}}
	writeTestProject(t, path, config)
	if _, err := runProjectCLI("-config", path); err != nil {
		t.Fatal(err)
	}
	load := func(cert, key string) tls.Certificate {
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, cert), filepath.Join(dir, key))
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	return mtlsFixture{dir, ca, path, config, readCertificate(t, filepath.Join(ca, rootName)),
		load("web.pem", "web-key.pem"), load("client.pem", "client-key.pem")}
}

func (f *mtlsFixture) pointTo(t *testing.T, server *httptest.Server, path string) {
	t.Helper()
	name, id := "localhost", "operator"
	f.config.Entries[0].Endpoints = projectEndpointList{{
		Address: server.Listener.Addr().String(), ServerName: &name, ClientEntry: &id, HealthPath: &path,
	}}
	writeTestProject(t, f.configPath, f.config)
}

func (f mtlsFixture) serve(t *testing.T, config *tls.Config, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(f.root)
	config.ClientCAs = pool
	if len(config.Certificates) == 0 {
		config.Certificates = []tls.Certificate{f.server}
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func verifyMTLSResult(t *testing.T, path string, reason string, options ...string) verification.Result {
	t.Helper()
	args := append([]string{"-verify-project", "-config", path, "-entry", "web", "-json"}, options...)
	raw, runErr := runProjectCLI(args...)
	var report projectTLSReport
	if err := json.Unmarshal(raw, &report); err != nil || (runErr == nil) != (reason == "ready") ||
		len(report.Results) != 1 || report.Results[0].ReasonCode != reason {
		t.Fatalf("want %q, got %s (%v, %v)", reason, raw, runErr, err)
	}
	return report.Results[0]
}

func TestProjectMTLSRequiresOptInAndHealthSuccess(t *testing.T) {
	f := makeMTLSFixture(t)
	var requests atomic.Int32
	server := f.serve(t, &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/ready" || len(r.TLS.VerifiedChains) == 0 ||
			certificate.Fingerprint(r.TLS.PeerCertificates[0].Raw) != certificate.Fingerprint(f.client.Certificate[0]) {
			t.Errorf("health request did not authenticate the selected client, method %s path %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	f.pointTo(t, server, "/ready")
	verifyMTLSResult(t, f.configPath, "mtls_not_enabled")
	if requests.Load() != 0 {
		t.Fatal("mTLS health request ran without opt-in")
	}
	result := verifyMTLSResult(t, f.configPath, "ready", "-mtls")
	if result.ClientEntry != "operator" || result.HealthPath != "/ready" || result.HTTPStatus != http.StatusNoContent {
		t.Fatalf("unexpected health result: %+v", result)
	}
	if err := os.Remove(filepath.Join(f.dir, "web-key.pem")); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(f.ca, rootName)
	t.Setenv("CAROOT", rootPath)
	verifyMTLSResult(t, f.configPath, "ready", "-mtls", "-ca-bundle", rootPath, "-sha256", certificate.Fingerprint(f.root.Raw))
	if requests.Load() != 2 {
		t.Fatalf("expected one health request per authenticated command, got %d", requests.Load())
	}
}

func TestProjectMTLSDoesNotDiscloseClientToDifferentLeaf(t *testing.T) {
	f := makeMTLSFixture(t)
	cert, key := filepath.Join(f.dir, "other.pem"), filepath.Join(f.dir, "other-key.pem")
	if _, err := runProjectCLI("-ecdsa", "-cert-file", cert, "-key-file", key, "localhost"); err != nil {
		t.Fatal(err)
	}
	other, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprintf("TLS-%x", version), func(t *testing.T) {
			var disclosed atomic.Bool
			server := f.serve(t, &tls.Config{MinVersion: version, MaxVersion: version,
				Certificates: []tls.Certificate{other}, ClientAuth: tls.RequireAndVerifyClientCert,
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					disclosed.Store(len(raw) != 0)
					if len(raw) != 0 {
						t.Error("mismatched server received the project client certificate")
					}
					return nil
				},
			}, func(http.ResponseWriter, *http.Request) { t.Error("mismatched server received an HTTP request") })
			f.pointTo(t, server, "/ready")
			result := verifyMTLSResult(t, f.configPath, "certificate_mismatch", "-mtls")
			if disclosed.Load() || result.ServerSHA256 != certificate.Fingerprint(other.Certificate[0]) {
				t.Fatalf("wrong server identity handling: %+v, disclosed=%v", result, disclosed.Load())
			}
		})
	}
}

func TestProjectMTLSHealthFailures(t *testing.T) {
	f := makeMTLSFixture(t)
	for _, tc := range []struct {
		name, reason string
		auth         tls.ClientAuthType
		status       int
	}{
		{"server does not request a client certificate", "client_certificate_not_requested", tls.NoClientCert, 0},
		{"rejected health status", "health_check_failed", tls.RequireAndVerifyClientCert, http.StatusServiceUnavailable},
		{"redirect", "health_check_failed", tls.RequireAndVerifyClientCert, http.StatusTemporaryRedirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := f.serve(t, &tls.Config{ClientAuth: tc.auth}, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path != "/ready" || tc.status == 0 {
					t.Error("unexpected health request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Location", "/never")
				w.WriteHeader(tc.status)
			})
			f.pointTo(t, server, "/ready")
			got := verifyMTLSResult(t, f.configPath, tc.reason, "-mtls", "-wait")
			if got.HTTPStatus != tc.status || got.Attempts != 1 || (requests.Load() == 1) != (tc.status != 0) {
				t.Fatalf("wrong health failure: %+v, requests=%d", got, requests.Load())
			}
		})
	}
	for _, suffix := range []string{".pem", "-key.pem"} {
		if err := os.WriteFile(filepath.Join(f.dir, "client"+suffix), testutil.ReadFile(t, filepath.Join(f.dir, "web"+suffix)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result := verifyMTLSResult(t, f.configPath, "client_certificate_unavailable", "-mtls")
	if !strings.Contains(result.Detail, "authorized for client authentication") || result.ServerSHA256 != "" {
		t.Fatalf("server-only certificate reached TLS as a client: %+v", result)
	}
}

func TestProjectMTLSHealthSharesTheNetworkDeadline(t *testing.T) {
	f := makeMTLSFixture(t)
	var requests atomic.Int32
	release := make(chan struct{})
	defer close(release)
	server := f.serve(t, &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}, func(_ http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	f.pointTo(t, server, "/ready")
	result := verifyMTLSResult(t, f.configPath, "timeout", "-mtls", "-wait", "-timeout", "750ms")
	if requests.Load() != 1 || result.Attempts != 1 || result.HTTPStatus != 0 {
		t.Fatalf("shared deadline did not bound the health request: %+v, requests=%d", result, requests.Load())
	}
}
