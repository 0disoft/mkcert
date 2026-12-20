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

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/testutil"
)

func canonicalManagedTestDir(t *testing.T, dir string) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func invokeManaged(t *testing.T, run composeCommand, args ...string) (managedReport, error) {
	t.Helper()
	return invokeManagedWithDocker(t, run, nil, args...)
}

func invokeManagedWithDocker(t *testing.T, run, docker composeCommand, args ...string) (managedReport, error) {
	t.Helper()
	if args[0] == "init" {
		args = append(args, "--compat-v2")
	}
	command, err := parseCommand(append([]string{"managed"}, args...), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	runErr := command.managed.run(&out, run, docker)
	var result managedReport
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("managed output %q: %v (%v)", out.Bytes(), err, runErr)
	}
	expectedVersion := 2
	if result.State == nil {
		expectedVersion = 3
	}
	if result.Version != expectedVersion || (result.Reason == "ok") != (runErr == nil) {
		t.Fatalf("managed report disagreed with the exit status: %s, %v", out.Bytes(), runErr)
	}
	return result, runErr
}

func managedTestCLI(t *testing.T, state string, run composeCommand) (func(string, ...string) (managedReport, error), func(string, ...string) managedReport) {
	t.Helper()
	call := func(action string, flags ...string) (managedReport, error) {
		t.Helper()
		return invokeManaged(t, run, append([]string{action, "--state", state, "--ca", "dev"}, flags...)...)
	}
	ok := func(action string, flags ...string) managedReport {
		t.Helper()
		result, err := call(action, flags...)
		if err != nil {
			t.Fatalf("%s failed: %+v, %v", action, result, err)
		}
		return result
	}
	return call, ok
}

func TestManagedImportsLegacyCAAndPreservesIssuedPair(t *testing.T) {
	dir, legacyCA := setupIssuance(t)
	if _, err := runProjectCLI("-install", "-ecdsa"); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "legacy.json")
	writeTestProject(t, legacy, projectConfig{SchemaVersion: 1, Entries: []projectEntry{{
		ID: "Web", Names: []string{"localhost"}, ECDSA: true, CertFile: "web.pem", KeyFile: "web-key.pem",
	}}})
	if _, err := runProjectCLI("-config", legacy); err != nil {
		t.Fatal(err)
	}
	legacyKey := testutil.ReadFile(t, filepath.Join(dir, "web-key.pem"))
	rootBefore := readCertificate(t, filepath.Join(legacyCA, rootName))
	legacyLeaf := readCertificate(t, filepath.Join(dir, "web.pem"))
	workspace := filepath.Join(dir, "managed")
	path := filepath.Join(dir, "managed.json")
	_, err := invokeManaged(t, nil, "migrate-project", "--ca", "dev", "--project", "web",
		"--config", legacy, "--out", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := invokeManaged(t, nil, "migrate-project", "--ca", "dev", "--project", "web",
		"--config", legacy, "--out", path); err == nil {
		t.Fatal("migration overwrote the existing manifest")
	}
	call, ok := managedTestCLI(t, workspace, nil)
	initial := ok("init", "--from-caroot", legacyCA)
	if initial.State.Current != certificate.Fingerprint(rootBefore.Raw) {
		t.Fatal("import changed the CA fingerprint")
	}
	store, err := openManagedStore(workspace, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolveActiveCA(store.keyDir(initial.State.Current)); err == nil {
		t.Fatal("legacy CAROOT can still open a managed signing generation")
	}
	registered := ok("register", "--config", path, "--legacy", legacy)
	managedID := managedLegacyID("Web")
	if registered.State.Deployment.Leaves[managedID] != certificate.Fingerprint(legacyLeaf.Raw) {
		t.Fatal("initial registration did not preserve the legacy leaf")
	}
	planned := ok("plan")
	if _, err := call("resume", "--plan", planned.PlanID); err == nil {
		t.Fatal("unapplied plan was accepted by resume")
	}
	committed := ok("apply", "--plan", planned.PlanID)
	d := committed.State.Deployment
	pair := store.certificateOutput(d.Artifact, managedID)
	if d.Leaves[managedID] != certificate.Fingerprint(legacyLeaf.Raw) || !bytes.Equal(testutil.ReadFile(t, pair.keyFile), legacyKey) {
		t.Fatal("first apply replaced an already-valid imported pair")
	}
	moved := filepath.Join(t.TempDir(), "project.json")
	if err := os.WriteFile(moved, testutil.ReadFile(t, path), 0600); err != nil {
		t.Fatal(err)
	}
	stale := ok("plan")
	rebound := ok("register", "--config", moved)
	if rebound.Project != "web" || rebound.State.Deployment.Artifact != d.Artifact {
		t.Fatal("moving the project replaced its deployment identity")
	}
	if _, err := call("apply", "--plan", stale.PlanID); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale plan was accepted: %v", err)
	}
}

func TestManagedComposeResumeAndGuardedRetirement(t *testing.T) {
	dir := t.TempDir()
	stateRoot := filepath.Join(dir, "state")
	projectPath := filepath.Join(dir, "project.json")
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("name: managed-test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var live atomic.Pointer[tls.Certificate]
	server := &http.Server{}
	go server.Serve(tls.NewListener(listener, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return live.Load(), nil
		},
	}))
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })

	host := "localhost"
	project := managed.Project{Version: 6, ID: "app", CA: "dev", Compose: "compose.yaml",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{host}, ECDSA: true}},
		Targets:      []managed.Target{{ID: "web", Service: "web", Certificate: "web"}},
		Checks: []managed.Check{
			{ID: "web-tls", Kind: "tls", Certificate: "web", Target: "web", Address: listener.Addr().String(), ServerName: &host},
			{ID: "node-trust", Kind: "node", Certificate: "web", Service: "app", Port: 3000, Path: "/ready"},
		},
	}
	if err := writeCAState(projectPath, &project); err != nil {
		t.Fatal(err)
	}
	var nodeReady, failUp = true, false
	calls := 0
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		services := map[string]managedComposeService{"web": {}, "app": {}}
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-f" && filepath.Base(args[i+1]) == "compose.json" {
				var override struct {
					Services map[string]managedComposeService
				}
				if err := readCAState(args[i+1], &override); err != nil {
					return nil, err
				}
				services["web"] = override.Services["web"]
			}
		}
		if slices.Contains(args, "config") {
			return json.Marshal(map[string]any{"name": "managed-test", "services": services})
		}
		if slices.Contains(args, "ps") {
			return []byte(`[{"Service":"web","State":"running"}]`), nil
		}
		if slices.Contains(args, "up") {
			calls++
			volume := services["web"].Volumes[0]
			pair, err := tls.LoadX509KeyPair(filepath.Join(volume.Source, "tls.crt"), filepath.Join(volume.Source, "tls.key"))
			if err != nil {
				return nil, err
			}
			live.Store(&pair)
			if failUp {
				return nil, errors.New("Compose reply lost after publish")
			}
			return nil, nil
		}
		if slices.Contains(args, "exec") {
			body := map[string]string{"status": "failed", "reason_code": "ca_untrusted"}
			status := 503
			if nodeReady {
				status = 200
				body = map[string]string{"status": "ready", "peer_leaf_sha256": certificate.Fingerprint(live.Load().Certificate[0])}
			}
			data, _ := json.Marshal(body)
			return json.Marshal(map[string]any{"http_status": status, "body": string(data)})
		}
		t.Fatalf("unexpected Compose command %v", args)
		return nil, nil
	}
	call, ok := managedTestCLI(t, stateRoot, run)
	old := ok("init", "--ecdsa").State.Current
	ok("register", "--config", projectPath)
	first := ok("plan")
	initial := ok("apply", "--plan", first.PlanID).State.Deployment
	project.Certificates[0].Names = append(project.Certificates[0].Names, "alternate.localhost")
	if err := writeCAState(projectPath, &project); err != nil {
		t.Fatal(err)
	}
	ok("register", "--config", projectPath)
	experimental := ok("plan")
	changed := ok("apply", "--plan", experimental.PlanID).State.Deployment
	if changed.Leaves["web"] == initial.Leaves["web"] {
		t.Fatal("certificate change did not publish a new leaf")
	}
	restored := ok("rollback", "--plan", experimental.PlanID)
	if restored.State.Deployment.Artifact != initial.Artifact ||
		certificate.Fingerprint(live.Load().Certificate[0]) != initial.Leaves["web"] || restored.TLS.Status != "verified" {
		t.Fatalf("deployment rollback did not restore and verify the prior generation: %+v", restored)
	}
	project.Certificates[0].Names = project.Certificates[0].Names[:1]
	if err := writeCAState(projectPath, &project); err != nil {
		t.Fatal(err)
	}
	ok("register", "--config", projectPath)
	beforeUpgrade := calls
	ok("prepare-ca", "--ecdsa")
	next := ok("activate-ca").State.Current
	if _, err := call("plan", "--operation", "retire"); err == nil {
		t.Fatal("retirement was planned before the new CA was deployed")
	}
	project.Checks[1].Path = "/changed"
	if err := writeCAState(projectPath, &project); err != nil {
		t.Fatal(err)
	}
	if _, err := call("register", "--config", projectPath); err == nil {
		t.Fatal("active rotation let a registered check change")
	}
	project.Checks[1].Path = "/ready"
	if err := writeCAState(projectPath, &project); err != nil {
		t.Fatal(err)
	}

	update := ok("plan")
	failUp = true
	interrupted, err := call("apply", "--plan", update.PlanID)
	if err == nil || interrupted.Phase != "staged" || interrupted.State.Pending != update.PlanID ||
		interrupted.State.Deployment.Artifact != initial.Artifact {
		t.Fatalf("interrupted deployment lost the previous state: %+v, %v", interrupted, err)
	}
	failUp = false
	resumed := ok("resume", "--plan", update.PlanID)
	if resumed.State.Pending != "" || resumed.State.Deployment.Artifact != interrupted.Plan.Deployment.Artifact ||
		resumed.State.Deployment.Issuer != next || resumed.TLS.Status != "verified" || calls != beforeUpgrade+2 {
		t.Fatalf("resume failed to converge the same artifact: %+v", resumed)
	}

	retire := ok("plan", "--operation", "retire")
	nodeReady = false
	blocked, err := call("apply", "--plan", retire.PlanID)
	if err == nil || blocked.State.Previous != old || len(blocked.Node) != 1 || blocked.Node[0].ReasonCode != "ca_untrusted" {
		t.Fatalf("failed Node trust did not prevent retirement: %+v, %v", blocked, err)
	}
	nodeReady = true
	retired := ok("resume", "--plan", retire.PlanID)
	if retired.State.Previous != "" || !slices.Contains(retired.State.History, old) || retired.Phase != "complete" ||
		retired.Plan.TLS == nil || retired.Plan.TLS.Status != "verified" {
		t.Fatalf("retirement did not persist verified evidence: %+v", retired)
	}
	reverted := ok("rollback", "--plan", retire.PlanID)
	if reverted.State.Previous != old || reverted.Phase != "rolled_back" || slices.Contains(reverted.State.History, old) {
		t.Fatalf("retirement compensation did not restore overlap: %+v", reverted)
	}
}

func TestManagedProjectRequiresIndependentVerificationForEachTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed.json")
	config := managed.Project{
		Version: 6, ID: "app", CA: "dev", Compose: "compose.yaml",
		Certificates: []managed.Certificate{{ID: "shared", Names: []string{"localhost"}}},
		Targets: []managed.Target{
			{ID: "web", Service: "web", Certificate: "shared"},
			{ID: "api", Service: "api", Certificate: "shared"},
		},
		Checks: []managed.Check{{ID: "web-tls", Kind: "tls", Target: "web", Certificate: "shared", Address: "localhost:8443"}},
	}
	if _, err := prepareManagedProject(config, path, "dev"); err == nil || !strings.Contains(err.Error(), "api") {
		t.Fatalf("one check was allowed to stand in for multiple deployments: %v", err)
	}
	config.Checks = append(config.Checks, managed.Check{ID: "api-tls", Kind: "tls", Target: "api", Certificate: "shared", Address: "localhost:8443"})
	if _, err := prepareManagedProject(config, path, "dev"); err == nil || !strings.Contains(err.Error(), "distinct TLS addresses") {
		t.Fatalf("duplicate service endpoints were accepted: %v", err)
	}
	config.Checks[1].Address = "localhost:9443"
	if _, err := prepareManagedProject(config, path, "dev"); err != nil {
		t.Fatal(err)
	}

	name := "localhost"
	config.Checks[0].ServerName, config.Checks[1].ServerName = &name, &name
	for _, pair := range [][2]string{
		{"localhost:8443", "localhost:08443"},
		{"127.0.0.1:8443", "127.0.0.1:08443"},
		{"[::1]:8443", "[0:0:0:0:0:0:0:1]:8443"},
		{"127.0.0.1:8443", "[::ffff:127.0.0.1]:8443"},
	} {
		config.Checks[0].Address, config.Checks[1].Address = pair[0], pair[1]
		if _, err := prepareManagedProject(config, path, "dev"); err == nil || !strings.Contains(err.Error(), "distinct TLS addresses") {
			t.Errorf("equivalent endpoints %v: %v", pair, err)
		}
	}
	config.Checks[0].Address, config.Checks[1].Address = "127.0.0.1:8443", "[::1]:8443"
	if _, err := prepareManagedProject(config, path, "dev"); err != nil {
		t.Fatalf("distinct loopback addresses: %v", err)
	}
}
