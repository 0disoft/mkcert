package app

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"

	"filippo.io/mkcert/internal/certificate"
)

func TestProjectWaitRetriesStaleLeafAndStopsOnWrongHostname(t *testing.T) {
	f := makeMTLSFixture(t)
	cert, key := filepath.Join(f.dir, "stale.pem"), filepath.Join(f.dir, "stale-key.pem")
	if _, err := runProjectCLI("-ecdsa", "-cert-file", cert, "-key-file", key, "localhost"); err != nil {
		t.Fatal(err)
	}
	stale, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := f.serve(t, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if calls.Add(1) == 1 {
			return &stale, nil
		}
		return &f.server, nil
	}}, func(http.ResponseWriter, *http.Request) { t.Error("TLS-only verification sent an HTTP request") })
	f.config.SchemaVersion = 2
	name := "localhost"
	f.config.Entries[0].Endpoints = projectEndpointList{{Address: server.Listener.Addr().String(), ServerName: &name}}
	writeTestProject(t, f.configPath, f.config)
	if result := verifyMTLSResult(t, f.configPath, "certificate_mismatch"); result.Attempts != 0 || calls.Load() != 1 {
		t.Fatalf("default verification retried: %+v, handshakes=%d", result, calls.Load())
	}
	calls.Store(0)
	if result := verifyMTLSResult(t, f.configPath, "ready", "-wait", "-timeout", "3s"); result.Attempts != 2 ||
		result.ServerSHA256 != certificate.Fingerprint(f.server.Certificate[0]) || result.Detail != "" {
		t.Fatalf("unexpected wait result: %+v", result)
	}
	calls.Store(0)
	name = "wrong.dev.test"
	writeTestProject(t, f.configPath, f.config)
	if result := verifyMTLSResult(t, f.configPath, "hostname_mismatch", "-wait", "-timeout", "3s"); result.Attempts != 1 || calls.Load() != 1 {
		t.Fatalf("hostname failure was retried: %+v, handshakes=%d", result, calls.Load())
	}
}

func TestProjectWaitAllowsLaterEndpointsWhileRetryingRefusedConnections(t *testing.T) {
	f := makeMTLSFixture(t)
	server := f.serve(t, &tls.Config{}, func(http.ResponseWriter, *http.Request) { t.Error("TLS-only verification sent an HTTP request") })
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	f.config.SchemaVersion = 2
	name := "localhost"
	endpoints := make(projectEndpointList, projectTLSWorkers+1)
	for i := range projectTLSWorkers {
		endpoints[i] = projectEndpoint{Address: refused, ServerName: &name}
	}
	endpoints[len(endpoints)-1] = projectEndpoint{Address: server.Listener.Addr().String(), ServerName: &name}
	f.config.Entries[0].Endpoints = endpoints
	writeTestProject(t, f.configPath, f.config)
	raw, runErr := runProjectCLI("-verify-project", "-config", f.configPath, "-wait", "-timeout", "750ms", "-json")
	var report projectTLSReport
	if err := json.Unmarshal(raw, &report); err != nil || runErr == nil || len(report.Results) != len(endpoints) {
		t.Fatalf("unexpected mixed wait report: %s (%v, %v)", raw, runErr, err)
	}
	for _, result := range report.Results[:projectTLSWorkers] {
		if result.ReasonCode != "connection_failed" || result.Attempts < 2 {
			t.Fatalf("refused endpoint did not keep its final reason and retry count: %+v", result)
		}
	}
	if last := report.Results[projectTLSWorkers]; last.Status != "verified" || last.Attempts != 1 {
		t.Fatalf("later healthy endpoint was starved by retries: %+v", last)
	}
}
