package app

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/testutil"
	"filippo.io/mkcert/internal/truststore"
)

func TestProjectDiagnosisCombinesReadOnlyChecks(t *testing.T) {
	dir, ca := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 2, Entries: []projectEntry{
		{ID: "web", Names: []string{"web.dev.test"}, CertFile: "web.pem", KeyFile: "web-key.pem", ECDSA: true},
		{ID: "api", Names: []string{"api.dev.test"}, CertFile: "api.pem", KeyFile: "api-key.pem", ECDSA: true},
	}}
	writeTestProject(t, path, config)
	initial := diagnoseTestProject(t, path)
	if initial.Status != "action_required" || initial.Trust.CA.ReasonCode != truststore.DiagnosisNoCA || initial.TLS != nil ||
		len(initial.Entries) != 2 || initial.Entries[0].Action != "create" || initial.Entries[0].ReasonCode != "pair_missing" {
		t.Fatalf("unexpected empty diagnosis: %+v", initial)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "project.json" {
		t.Fatalf("diagnosis wrote to an empty project: %v (%v)", entries, err)
	}
	oldCert, oldKey := filepath.Join(dir, "old.pem"), filepath.Join(dir, "old-key.pem")
	if _, err := runProjectCLI("-ecdsa", "-cert-file", oldCert, "-key-file", oldKey, "web.dev.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := runProjectCLI("-config", path, "-entry", "web"); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "web.pem"), filepath.Join(dir, "web-key.pem")
	old, err := tls.LoadX509KeyPair(oldCert, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	current, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	var presented atomic.Pointer[tls.Certificate]
	presented.Store(&old)
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("diagnosis sent an HTTP request")
	}))
	server.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		connections.Add(1)
		return presented.Load(), nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	serverName := "web.dev.test"
	config.Entries[0].Endpoints = projectEndpointList{{Address: server.Listener.Addr().String(), ServerName: &serverName}}
	writeTestProject(t, path, config)
	beforeCert, beforeKey := testutil.ReadFile(t, certPath), testutil.ReadFile(t, keyPath)
	removed := []string{filepath.Join(ca, rootKeyName), filepath.Join(dir, fileio.EnsureLockName)}
	for _, removedPath := range removed {
		if err := os.Remove(removedPath); err != nil {
			t.Fatal(err)
		}
	}
	local := diagnoseTestProject(t, path, "-entry", "web")
	if connections.Load() != 0 || local.Status != "ready" || local.TLS != nil || len(local.Entries) != 1 ||
		local.Entries[0].ID != "web" || local.Entries[0].Action != "reuse" {
		t.Fatalf("offline diagnosis: %+v, connections=%d", local, connections.Load())
	}
	stale := diagnoseTestProject(t, path, "-entry", "web", "-live", "-timeout", "3s")
	if stale.Status != "action_required" || stale.TLS == nil || len(stale.TLS.Results) != 1 ||
		stale.TLS.ExpectedCA != stale.Trust.CA.FingerprintSHA256 || stale.Entries[0].Action != "reuse" {
		t.Fatalf("unexpected stale service report: %+v", stale)
	}
	if got := stale.TLS.Results[0]; got.ReasonCode != "certificate_mismatch" ||
		got.ServerSHA256 != certificate.Fingerprint(old.Certificate[0]) || got.ProjectSHA256 != certificate.Fingerprint(current.Certificate[0]) {
		t.Fatalf("wrong stale leaf: %+v", got)
	}
	presented.Store(&current)
	live := diagnoseTestProject(t, path, "-entry", "web", "-live")
	if live.Status != "ready" || live.TLS == nil || len(live.TLS.Results) != 1 ||
		live.TLS.Results[0].ReasonCode != "ready" || connections.Load() != 2 {
		t.Fatalf("unexpected current service report: %+v, connections=%d", live, connections.Load())
	}
	if !bytes.Equal(beforeCert, testutil.ReadFile(t, certPath)) || !bytes.Equal(beforeKey, testutil.ReadFile(t, keyPath)) {
		t.Fatal("diagnosis changed the certificate pair")
	}
	for _, absent := range append(removed, filepath.Join(dir, "api.pem")) {
		if _, err := os.Lstat(absent); !os.IsNotExist(err) {
			t.Errorf("diagnosis recreated %q: %v", absent, err)
		}
	}
}

func TestProjectDiagnosisReportsInvalidLiveScopeAndMissingCA(t *testing.T) {
	dir, _ := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 1, Entries: []projectEntry{
		{ID: "app", Names: []string{"localhost"}, CertFile: "app.pem", KeyFile: "app-key.pem"},
	}}
	writeTestProject(t, path, config)
	if report := diagnoseTestProject(t, path); report.Status != "action_required" || report.TLS != nil {
		t.Fatalf("v1 project should support local diagnosis: %+v", report)
	}
	raw, err := runProjectCLI("-diagnose", "-config", path, "-live", "-json")
	var invalid projectDiagnosisReport
	if err == nil || !strings.Contains(err.Error(), "-live requires project schema_version 2") || json.Unmarshal(raw, &invalid) != nil ||
		invalid.Status != "failed" || invalid.TLS == nil || invalid.TLS.ReasonCode != "invalid_project" || len(invalid.Entries) != 1 {
		t.Fatalf("invalid live scope: %s (%v)", raw, err)
	}
	config.SchemaVersion = 2
	config.Entries[0].Endpoints = projectEndpointList{{Address: "localhost:8443"}}
	writeTestProject(t, path, config)
	missing := diagnoseTestProject(t, path, "-live")
	if missing.Status != "action_required" || missing.TLS == nil || missing.TLS.Status != "skipped" ||
		missing.TLS.ReasonCode != "ca_missing" || len(missing.TLS.Results) != 0 {
		t.Fatalf("unexpected missing CA report: %+v", missing)
	}
}

func diagnoseTestProject(t *testing.T, path string, options ...string) projectDiagnosisReport {
	t.Helper()
	raw, err := runProjectCLI(append([]string{"-diagnose", "-config", path, "-json"}, options...)...)
	if err != nil {
		t.Fatalf("diagnosis failed: %v\n%s", err, raw)
	}
	var report projectDiagnosisReport
	if err := json.Unmarshal(raw, &report); err != nil || report.SchemaVersion != 1 || report.Trust.SchemaVersion != 1 {
		t.Fatalf("unexpected diagnosis: %s (%v)", raw, err)
	}
	return report
}
