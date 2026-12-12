package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/verification"
)

func TestVerifyProjectRetryKeepsLastMismatch(t *testing.T) {
	// Leave the TCP listener open without completing the next TLS handshake.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	checks := []pendingProjectTLSCheck{{endpoint: verification.Endpoint{Address: ln.Addr().String(), Name: "localhost"}}}
	results := []verification.Result{{
		Attempts: 1, Status: "failed", ReasonCode: "certificate_mismatch",
		ServerSHA256: "previous", ProjectSHA256: "expected", Detail: "wrong leaf",
	}}
	verifyProjectTLSChecks(ctx, nil, checks, results, true)
	got := results[0]
	if got.Attempts != 2 || got.ReasonCode != "certificate_mismatch" || got.ServerSHA256 != "previous" ||
		got.Status != "failed" || got.Detail != "wrong leaf" {
		t.Fatalf("lost mismatch after timeout: %+v", got)
	}
}

func TestVerifyProjectTLS(t *testing.T) {
	dir, ca := setupIssuance(t)
	configPath := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 2, Entries: []projectEntry{
		{ID: "web", Names: []string{"web.dev.test"}, ECDSA: true, CertFile: "web.pem", KeyFile: "web-key.pem"},
		{ID: "api", Names: []string{"web.dev.test", "127.0.0.1"}, ECDSA: true, CertFile: "api.pem", KeyFile: "api-key.pem"},
		{ID: "missing", Names: []string{"web.dev.test"}, CertFile: "missing.pem", KeyFile: "missing-key.pem"},
		{ID: "offline", Names: []string{"offline.dev.test"}, CertFile: "offline.pem", KeyFile: "offline-key.pem"},
	}}
	writeTestProject(t, configPath, config)
	if _, err := runProjectCLI("-config", configPath, "-entry", "web", "-entry", "api"); err != nil {
		t.Fatal(err)
	}
	load := func(cert, key string) tls.Certificate {
		t.Helper()
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, cert), filepath.Join(dir, key))
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	web := load("web.pem", "web-key.pem")
	api := load("api.pem", "api-key.pem")
	otherCA := filepath.Join(dir, "other-ca")
	t.Setenv("CAROOT", otherCA)
	if _, err := runProjectCLI("-ecdsa", "-cert-file", filepath.Join(dir, "other.pem"),
		"-key-file", filepath.Join(dir, "other-key.pem"), "web.dev.test"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAROOT", ca)
	other := load("other.pem", "other-key.pem")
	sni := make(chan string, 8)
	listen := func(pair tls.Certificate, observe bool) string {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if observe {
				sni <- info.ServerName
			}
			return &pair, nil
		}}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server.Listener.Addr().String()
	}
	webAddress, apiAddress, otherAddress := listen(web, true), listen(api, false), listen(other, false)
	webName, wrongName := "web.dev.test.", "wrong.dev.test"
	config.Entries[0].Endpoints = projectEndpointList{
		{Address: webAddress, ServerName: &webName},
		{Address: webAddress, ServerName: &wrongName},
		{Address: apiAddress, ServerName: &webName},
		{Address: otherAddress, ServerName: &webName},
	}
	config.Entries[1].Endpoints = projectEndpointList{{Address: apiAddress}}
	config.Entries[2].Endpoints = projectEndpointList{{Address: webAddress, ServerName: &webName}}
	writeTestProject(t, configPath, config)
	removed := []string{filepath.Join(ca, rootKeyName), filepath.Join(dir, "web-key.pem"),
		filepath.Join(dir, "api-key.pem"), filepath.Join(dir, fileio.EnsureLockName)}
	for _, path := range removed {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TRUST_STORES", "invalid")
	run := func(want string, flags ...string) projectTLSReport {
		t.Helper()
		raw, runErr := runProjectCLI(append([]string{"-verify-project", "-config", configPath, "-json"}, flags...)...)
		var report projectTLSReport
		if err := json.Unmarshal(raw, &report); err != nil || report.SchemaVersion != 1 || report.ReasonCode != want ||
			(report.Status == "verified") != (want == "ready") || (runErr == nil) != (want == "ready") || report.ExpectedCA == "" {
			t.Fatalf("want %s, got %s (%v, %v)", want, raw, runErr, err)
		}
		return report
	}
	report := run("verification_failed")
	want := []struct{ id, address, name, reason, peer string }{
		{"web", webAddress, "web.dev.test", "ready", certificate.Fingerprint(web.Certificate[0])},
		{"web", webAddress, wrongName, "hostname_mismatch", certificate.Fingerprint(web.Certificate[0])},
		{"web", apiAddress, "web.dev.test", "certificate_mismatch", certificate.Fingerprint(api.Certificate[0])},
		{"web", otherAddress, "web.dev.test", "chain_untrusted", certificate.Fingerprint(other.Certificate[0])},
		{"api", apiAddress, "127.0.0.1", "ready", certificate.Fingerprint(api.Certificate[0])},
		{"missing", webAddress, "web.dev.test", "project_certificate_unavailable", ""},
	}
	if len(report.Results) != len(want) {
		t.Fatalf("got %d results, want %d", len(report.Results), len(want))
	}
	for i, expected := range want {
		got := report.Results[i]
		if got.ProjectID != expected.id || got.Endpoint != expected.address || got.ServerName != expected.name ||
			got.ReasonCode != expected.reason || got.ServerSHA256 != expected.peer ||
			(got.Detail == "") != (expected.reason == "ready") {
			t.Errorf("result %d = %+v, want %+v", i, got, expected)
		}
		if expected.reason == "ready" && got.ProjectSHA256 != got.ServerSHA256 {
			t.Errorf("result %d expected leaf fingerprint: %+v", i, got)
		}
	}
	seenSNI := make(map[string]int)
	for len(sni) != 0 {
		seenSNI[<-sni]++
	}
	if len(seenSNI) != 2 || seenSNI["web.dev.test"] != 1 || seenSNI[wrongName] != 1 {
		t.Fatalf("unexpected certificate selection requests: %v", seenSNI)
	}
	config.Entries[0].Endpoints = config.Entries[0].Endpoints[:1]
	writeTestProject(t, configPath, config)
	selected := run("ready", "-entry", "api", "-entry", "web")
	if len(selected.Results) != 2 || selected.Results[0].ProjectID != "web" || selected.Results[1].ProjectID != "api" {
		t.Fatalf("selected results were not in configuration order: %+v", selected.Results)
	}
	if report := run("invalid_project", "-entry", "offline"); len(report.Results) != 0 {
		t.Fatalf("unexpected results for an entry without endpoints: %+v", report.Results)
	}
	for _, path := range removed {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("verification unexpectedly recreated %q: %v", path, err)
		}
	}
}

func TestProjectEndpointConfiguration(t *testing.T) {
	dir, _ := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	first := `{"id":"web","names":["localhost"],"cert_file":"web.pem","key_file":"web-key.pem"}`
	second := `{"id":"api","names":["localhost"],"cert_file":"api.pem","key_file":"api-key.pem"`
	for _, tc := range []struct{ name, version, field, want string }{
		{"version 1", "1", `,"endpoints":[{"address":"localhost:8443"}]`, "endpoints require project schema_version 2"},
		{"empty list", "2", `,"endpoints":[]`, "endpoints must include"},
		{"null list", "2", `,"endpoints":null`, "endpoints must include"},
		{"bad address", "2", `,"endpoints":[{"address":"https://localhost:8443"}]`, "address"},
		{"bad server name", "2", `,"endpoints":[{"address":"localhost:8443","server_name":"*.dev.test"}]`, "server_name"},
		{"empty server name", "2", `,"endpoints":[{"address":"localhost:8443","server_name":""}]`, "server_name"},
		{"unknown field", "2", `,"endpoints":[{"address":"localhost:8443","insecure":true}]`, "unknown field"},
		{"mTLS in version 2", "2", `,"endpoints":[{"address":"localhost:8443","client_entry":"web","health_path":"/ready"}]`, "require project schema_version 3"},
		{"missing health path", "3", `,"endpoints":[{"address":"localhost:8443","client_entry":"web"}]`, "client_entry and health_path are required together"},
		{"external health URL", "3", `,"endpoints":[{"address":"localhost:8443","client_entry":"web","health_path":"https://other.test/ready"}]`, "health_path must be an absolute URL path"},
		{"health query", "3", `,"endpoints":[{"address":"localhost:8443","client_entry":"web","health_path":"/ready?check=true"}]`, "health_path must be an absolute URL path"},
		{"server-only client entry", "3", `,"endpoints":[{"address":"localhost:8443","client_entry":"web","health_path":"/ready"}]`, "must reference an entry with client: true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := `{"schema_version":` + tc.version + `,"entries":[` + first + `,` + second + tc.field + `}]}`
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := runProjectCLI("-plan", "-config", path, "-entry", "web"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestVerifyProjectTLSSharedDeadline(t *testing.T) {
	dir, _ := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	const total = 2*projectTLSWorkers + 1
	accepted := make(chan net.Conn, total)
	go func() {
		defer close(accepted)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Hold each socket open without a TLS handshake until the check returns.
			accepted <- conn
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		for conn := range accepted {
			_ = conn.Close()
		}
	})
	endpoints := make(projectEndpointList, total)
	for i := range endpoints {
		endpoints[i] = projectEndpoint{Address: listener.Addr().String()}
	}
	writeTestProject(t, path, projectConfig{SchemaVersion: 2, Entries: []projectEntry{
		{ID: "web", Names: []string{"127.0.0.1"}, ECDSA: true, CertFile: "web.pem", KeyFile: "web-key.pem", Endpoints: endpoints},
	}})
	if _, err := runProjectCLI("-config", path); err != nil {
		t.Fatal(err)
	}
	raw, runErr := runProjectCLI("-verify-project", "-config", path, "-timeout", "1s", "-json")
	if count := len(accepted); count < 2 || count > projectTLSWorkers {
		t.Errorf("opened %d connections, expected between 2 and %d", count, projectTLSWorkers)
	}
	var report projectTLSReport
	if err := json.Unmarshal(raw, &report); err != nil || runErr == nil || len(report.Results) != total {
		t.Fatalf("expected %d failed results, got %s (%v, %v)", total, raw, runErr, err)
	}
	for i, result := range report.Results {
		if result.ReasonCode != "timeout" {
			t.Errorf("result %d = %+v, want timeout", i, result)
		}
	}
}
