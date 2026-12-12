package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/testutil"
)

type composeDeploymentFixture struct {
	t       *testing.T
	dir     string
	config  string
	project projectConfig
	certs   map[string]*atomic.Pointer[tls.Certificate]
	reloads [][]string
	restart func(int, string) error
}

func newComposeDeploymentFixture(t *testing.T) *composeDeploymentFixture {
	t.Helper()
	dir, _ := setupIssuance(t)
	compose := "compose.yml"
	if err := os.WriteFile(filepath.Join(dir, compose), []byte("name: mkcert-test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f := &composeDeploymentFixture{
		t: t, dir: dir, config: filepath.Join(dir, "project.json"),
		project: projectConfig{SchemaVersion: 4, ComposeFile: &compose},
		certs:   make(map[string]*atomic.Pointer[tls.Certificate]),
	}
	for _, name := range []string{"web", "api"} {
		f.project.Entries = append(f.project.Entries, projectEntry{
			ID: name, Names: []string{"localhost"}, ECDSA: true, ComposeService: &name,
			CertFile: name + ".pem", KeyFile: name + "-key.pem",
		})
	}
	writeTestProject(t, f.config, f.project)
	if _, err := runProjectCLI("-config", f.config); err != nil {
		t.Fatal(err)
	}
	for i := range f.project.Entries {
		entry := &f.project.Entries[i]
		slot := &atomic.Pointer[tls.Certificate]{}
		f.certs[entry.ID] = slot
		if err := f.load(entry.ID); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{}
		go server.Serve(tls.NewListener(listener, &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return slot.Load(), nil },
		}))
		t.Cleanup(func() { _ = listener.Close(); _ = server.Close() })
		host := "localhost"
		entry.Endpoints = projectEndpointList{{Address: listener.Addr().String(), ServerName: &host}}
	}
	writeTestProject(t, f.config, f.project)
	return f
}

func (f *composeDeploymentFixture) load(service string) error {
	pair, err := tls.LoadX509KeyPair(filepath.Join(f.dir, service+".pem"), filepath.Join(f.dir, service+"-key.pem"))
	if err == nil {
		f.certs[service].Store(&pair)
	}
	return err
}

func (f *composeDeploymentFixture) compose(_ context.Context, _ string, args ...string) ([]byte, error) {
	if slices.Contains(args, "config") {
		volumes := []managed.ComposeBind{{Type: "bind", Source: f.dir}}
		return json.Marshal(map[string]any{
			"name": "mkcert-test", "services": map[string]any{
				"web": map[string]any{"volumes": volumes}, "api": map[string]any{"volumes": volumes},
			},
		})
	}
	if index := slices.Index(args, "ps"); index >= 0 {
		var rows []map[string]string
		for _, service := range args[index+4:] {
			rows = append(rows, map[string]string{"Service": service, "State": "running"})
		}
		return json.Marshal(rows)
	}
	start := slices.Index(args, "restart")
	if start < 0 || start+2 >= len(args) || args[start+1] != "--no-deps" {
		f.t.Fatalf("unexpected Compose command: %v", args)
	}
	services := args[start+2:]
	f.reloads = append(f.reloads, slices.Clone(services))
	for _, service := range services {
		if f.restart != nil {
			if err := f.restart(len(f.reloads), service); err != nil {
				return nil, err
			}
		} else if err := f.load(service); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (f *composeDeploymentFixture) run(mode string) (deploymentReport, error) {
	f.t.Helper()
	command, err := parseCommand([]string{"-deploy-project", mode, "-config", f.config, "-timeout", "400ms", "-json"}, &bytes.Buffer{})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := command.selectCA(); err != nil {
		f.t.Fatal(err)
	}
	var stdout bytes.Buffer
	err = command.runProjectDeployment(&stdout, f.compose)
	var report deploymentReport
	if decodeErr := json.Unmarshal(stdout.Bytes(), &report); decodeErr != nil {
		f.t.Fatalf("parse %q: %v", stdout.Bytes(), decodeErr)
	}
	return report, err
}

func (f *composeDeploymentFixture) change(names ...string) {
	f.t.Helper()
	for i := range f.project.Entries {
		if slices.Contains(names, f.project.Entries[i].ID) {
			f.project.Entries[i].Names = []string{"localhost", "updated.test"}
		}
	}
	writeTestProject(f.t, f.config, f.project)
}

func TestComposeDeploymentRestartsOnlyChangedServices(t *testing.T) {
	f := newComposeDeploymentFixture(t)
	f.change("api")
	beforeWeb := testutil.ReadFile(t, filepath.Join(f.dir, "web.pem"))
	beforeAPI := testutil.ReadFile(t, filepath.Join(f.dir, "api.pem"))
	previousEndpointCertificate := f.certs["api"].Load()
	plan, err := f.run("plan")
	if err != nil || plan.Status != "planned" || !slices.Equal(plan.Services, []string{"api"}) || len(f.reloads) != 0 {
		t.Fatalf("preview = %+v, restarts %v, error %v", plan, f.reloads, err)
	}
	if !bytes.Equal(beforeAPI, testutil.ReadFile(t, filepath.Join(f.dir, "api.pem"))) {
		t.Fatal("preview changed the API certificate")
	}
	report, err := f.run("apply")
	if err != nil || report.Status != "applied" || report.Verification == nil || report.Verification.Status != "verified" ||
		len(f.reloads) != 1 || !slices.Equal(f.reloads[0], []string{"api"}) {
		t.Fatalf("apply = %+v, restarts %v, error %v", report, f.reloads, err)
	}
	if !bytes.Equal(beforeWeb, testutil.ReadFile(t, filepath.Join(f.dir, "web.pem"))) ||
		bytes.Equal(beforeAPI, testutil.ReadFile(t, filepath.Join(f.dir, "api.pem"))) {
		t.Fatal("apply did not replace just the API certificate")
	}
	report, err = f.run("apply")
	if err != nil || report.Status != "unchanged" || len(f.reloads) != 1 {
		t.Fatalf("reapply = %+v, restarts %v, error %v", report, f.reloads, err)
	}
	f.certs["api"].Store(previousEndpointCertificate)
	report, err = f.run("apply")
	if err == nil || report.Verification == nil || len(f.reloads) != 1 ||
		report.Verification.Results[1].ReasonCode != "certificate_mismatch" {
		t.Fatalf("reapply missed a stale live endpoint: %+v, restarts %v, error %v", report, f.reloads, err)
	}
}

func TestComposeDeploymentRollsBackAfterStaleEndpoint(t *testing.T) {
	f := newComposeDeploymentFixture(t)
	f.change("web", "api")
	beforeWeb := testutil.ReadFile(t, filepath.Join(f.dir, "web.pem"))
	beforeAPIKey := testutil.ReadFile(t, filepath.Join(f.dir, "api-key.pem"))
	f.restart = func(attempt int, name string) error {
		if attempt == 1 && name == "api" {
			return nil // This service still presents the previous generation.
		}
		return f.load(name)
	}
	report, err := f.run("apply")
	if err == nil || report.Status != "rolled_back" || report.Verification == nil ||
		report.Verification.Results[1].ReasonCode != "certificate_mismatch" || report.Rollback == nil ||
		report.Rollback.Status != "verified" || len(f.reloads) != 2 {
		t.Fatalf("failed deployment = %+v, restarts %v, error %v", report, f.reloads, err)
	}
	if !bytes.Equal(beforeWeb, testutil.ReadFile(t, filepath.Join(f.dir, "web.pem"))) ||
		!bytes.Equal(beforeAPIKey, testutil.ReadFile(t, filepath.Join(f.dir, "api-key.pem"))) {
		t.Fatal("rollback did not restore the previous PEM files")
	}
}

func TestComposeDeploymentCanRecoverAfterRestartFailure(t *testing.T) {
	f := newComposeDeploymentFixture(t)
	f.change("api")
	certPath := filepath.Join(f.dir, "api.pem")
	previousCert := testutil.ReadFile(t, certPath)
	var stagedCert []byte
	f.restart = func(attempt int, _ string) error {
		if attempt == 1 {
			stagedCert = testutil.ReadFile(t, certPath)
		}
		return errors.New("Docker unavailable")
	}
	report, err := f.run("apply")
	if err == nil || report.Status != "recovery_required" || !strings.Contains(err.Error(), "rerun -deploy-project recover") {
		t.Fatalf("failed deployment = %+v, %v", report, err)
	}
	report, err = f.run("apply")
	if err == nil || report.Status != "recovery_required" || len(f.reloads) != 2 {
		t.Fatalf("apply crossed the recovery boundary: %+v, %v", report, err)
	}
	external := []byte("external write")
	if err := os.WriteFile(certPath, external, 0600); err != nil {
		t.Fatal(err)
	}
	report, err = f.run("recover")
	if err == nil || !strings.Contains(err.Error(), "changed outside") || report.Status != "recovery_required" ||
		!bytes.Equal(external, testutil.ReadFile(t, certPath)) || len(f.reloads) != 2 {
		t.Fatalf("recovery overwrote an external change: %+v, %v", report, err)
	}
	// Simulate interruption between publishing the certificate and key.
	if err := os.WriteFile(certPath, stagedCert, 0600); err != nil {
		t.Fatal(err)
	}
	f.restart = nil
	report, err = f.run("recover")
	if err != nil || report.Status != "rolled_back" || report.Rollback == nil || report.Rollback.Status != "verified" {
		t.Fatalf("recover = %+v, %v", report, err)
	}
	if !bytes.Equal(previousCert, testutil.ReadFile(t, certPath)) {
		t.Fatal("recovery left half of the replacement pair published")
	}
	report, err = f.run("recover")
	if err != nil || report.Status != "nothing_to_recover" || len(f.reloads) != 3 {
		t.Fatalf("repeat recover = %+v, %v", report, err)
	}
}
