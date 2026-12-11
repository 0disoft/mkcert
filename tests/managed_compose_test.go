package releasecheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type composeReleaseReport struct {
	Phase  string `json:"phase"`
	Reason string `json:"reason_code"`
	Detail string `json:"detail"`
	PlanID string `json:"plan_id"`
	Plan   struct {
		Deployment struct {
			Artifact string            `json:"artifact"`
			Leaves   map[string]string `json:"leaves"`
		} `json:"staged_deployment"`
	} `json:"plan"`
	TLS struct {
		Status  string `json:"status"`
		Results []struct {
			Leaf string `json:"server_fingerprint_sha256"`
		} `json:"results"`
	} `json:"tls"`
	Node []struct {
		Status string `json:"status"`
		Reason string `json:"reason_code"`
		Leaf   string `json:"peer_leaf_sha256"`
	} `json:"node"`
	Validation struct {
		ComposeStatus string `json:"compose_status"`
	} `json:"validation"`
	Prune struct {
		Artifacts []struct {
			ID     string `json:"artifact"`
			Status string `json:"status"`
		} `json:"artifacts"`
	} `json:"prune"`
}

// Opt in with MKCERT_TEST_MANAGED_COMPOSE=1 on a Docker host. Each run uses
// a disposable Compose project, CA state and loopback ports.
func TestManagedComposeRelease(t *testing.T) {
	if os.Getenv("MKCERT_TEST_MANAGED_COMPOSE") != "1" {
		t.Skip("set MKCERT_TEST_MANAGED_COMPOSE=1 to test the release with Docker Compose")
	}
	asset := releaseAsset(t, os.Getenv("MKCERT_RELEASE_DIR"), os.Getenv("MKCERT_RELEASE_VERSION"))
	dir := t.TempDir()
	t.Setenv("COMPOSE_PROJECT_NAME", "mkcert-smoke-"+strings.ToLower(rand.Text()))
	t.Setenv("COMPOSE_PROFILES", "")
	t.Setenv("MKCERT_NODE_CA", "/trust/rootCA.pem")
	t.Setenv("CAROOT", filepath.Join(dir, "legacy-ca"))
	allocatePort := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	api, frontend := allocatePort(), allocatePort()
	apiAddress, frontendAddress := api.Addr().String(), frontend.Addr().String()
	fixture := filepath.Join("..", "examples", "compose-node-readiness")
	for _, name := range []string{"compose.yaml", "server.mjs", "nginx.conf", "project-v6.json"} {
		data := readReleaseFile(t, filepath.Join(fixture, name))
		switch name {
		case "nginx.conf":
			data = bytes.ReplaceAll(data, []byte("/certs/api.pem"), []byte("/run/mkcert/tls.crt"))
			data = bytes.ReplaceAll(data, []byte("/certs/api-key.pem"), []byte("/run/mkcert/tls.key"))
		case "compose.yaml":
			data = bytes.ReplaceAll(data, []byte("127.0.0.1:8443"), []byte(apiAddress))
			data = bytes.ReplaceAll(data, []byte("127.0.0.1:8080"), []byte(frontendAddress))
		case "project-v6.json":
			data = bytes.ReplaceAll(data, []byte("127.0.0.1:8443"), []byte(apiAddress))
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := func(name string, args ...string) ([]byte, []byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		return out, stderr.Bytes(), errors.Join(err, ctx.Err())
	}
	compose := func(args ...string) ([]byte, []byte, error) {
		return command("docker", append([]string{"compose", "-f", "compose.yaml"}, args...)...)
	}
	runCompose := func(args ...string) {
		t.Helper()
		if out, stderr, err := compose(args...); err != nil {
			t.Fatalf("docker compose %v: %v\n%s\n%s", args, err, stderr, out)
		}
	}
	state := filepath.Join(dir, "state")
	runManaged := func(wantExit int, args ...string) composeReleaseReport {
		t.Helper()
		out, stderr, err := command(asset, append([]string{"managed"}, args...)...)
		var exit *exec.ExitError
		if (wantExit == 0 && err != nil) || (wantExit != 0 && (!errors.As(err, &exit) || exit.ExitCode() != wantExit)) {
			t.Fatalf("managed %v: expected exit %d, got %v\n%s\n%s", args, wantExit, err, stderr, out)
		}
		var report composeReleaseReport
		if err := json.Unmarshal(out, &report); err != nil || (report.Reason == "ok") != (wantExit == 0) {
			t.Fatalf("managed %v: unexpected JSON %s (%v)", args, out, err)
		}
		return report
	}
	mk := func(wantExit int, action string, options ...string) composeReleaseReport {
		t.Helper()
		return runManaged(wantExit, append([]string{action, "--state", state, "--ca", "dev"}, options...)...)
	}
	if report := runManaged(0, "validate", "--config", "project-v6.json", "--compose"); report.Validation.ComposeStatus != "verified" {
		t.Fatalf("Compose preflight did not run: %+v", report)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("preflight changed managed state: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, stderr, _ := compose("logs", "--no-color", "--tail", "30")
			t.Logf("Compose logs:\n%s\n%s", out, stderr)
		}
		if out, stderr, err := compose("down", "--volumes", "--remove-orphans"); err != nil {
			t.Errorf("clean up Compose project: %v\n%s\n%s", err, stderr, out)
		}
	})
	mk(0, "init", "--ecdsa")
	if err := os.Mkdir(filepath.Join(dir, "certs"), 0700); err != nil {
		t.Fatal(err)
	}
	mk(0, "export-ca", "--out", "certs/rootCA.pem")
	if err := errors.Join(api.Close(), frontend.Close()); err != nil {
		t.Fatal(err)
	}
	runCompose("up", "--detach", "--no-deps", "frontend")
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)
	// Before the API exists, allow the app's upstream timeout to elapse.
	// Any HTTP response confirms that the Node probe is listening.
	deadline := time.Now().Add(30 * time.Second)
	for {
		response, err := client.Get("http://" + frontendAddress + "/certificates/ready")
		if err == nil {
			response.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("frontend did not start: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	assertDeployment := func(report composeReleaseReport, leaf string) {
		t.Helper()
		if leaf == "" || report.Phase != "complete" || report.TLS.Status != "verified" || len(report.TLS.Results) != 1 ||
			report.TLS.Results[0].Leaf != leaf || len(report.Node) != 1 || report.Node[0].Status != "ready" || report.Node[0].Leaf != leaf {
			t.Fatalf("expected TLS and Node to observe deployed leaf %q: %+v", leaf, report)
		}
	}
	assertDockerOrigin := func(id string) {
		t.Helper()
		path := filepath.Join(state, "authorities", "dev", "deployments", id, "docker-origin.json")
		data := readReleaseFile(t, path)
		var origin struct {
			Engine    string `json:"docker_engine"`
			Uncertain bool   `json:"uncertain"`
		}
		if err := json.Unmarshal(data, &origin); err != nil || origin.Engine == "" || origin.Uncertain {
			t.Fatalf("deployment %q did not record a known Docker engine: %s (%v)", id, data, err)
		}
	}
	mk(0, "register", "--config", "project-v6.json")
	initialPlan := mk(0, "plan").PlanID
	initial := mk(0, "apply", "--plan", initialPlan)
	firstLeaf := initial.Plan.Deployment.Leaves["api"]
	assertDeployment(initial, firstLeaf)
	assertDockerOrigin(initial.Plan.Deployment.Artifact)

	// Rotate just the leaf and stop its consumer to interrupt real verification.
	manifest := filepath.Join(dir, "project-v6.json")
	data := readReleaseFile(t, manifest)
	updated := bytes.Replace(data, []byte(`"localhost", "api"`), []byte(`"localhost", "api", "smoke.localhost"`), 1)
	if bytes.Equal(data, updated) {
		t.Fatal("example fixture changed: could not add a SAN to the API certificate")
	}
	if err := os.WriteFile(manifest, updated, 0600); err != nil {
		t.Fatal(err)
	}
	mk(0, "register", "--config", "project-v6.json")
	nextPlan := mk(0, "plan").PlanID
	runCompose("stop", "frontend")
	interrupted := mk(1, "apply", "--plan", nextPlan)
	staged := interrupted.Plan.Deployment
	if staged.Artifact == "" || staged.Leaves["api"] == "" || staged.Leaves["api"] == firstLeaf || interrupted.Phase != "staged" ||
		interrupted.TLS.Status != "verified" || len(interrupted.Node) != 1 || interrupted.Node[0].Reason != "compose_exec_failed" {
		t.Fatalf("expected a staged leaf and a failed live Node check: %+v", interrupted)
	}
	runCompose("up", "--wait", "--wait-timeout", "30", "--no-deps", "frontend")
	resumed := mk(0, "resume", "--plan", nextPlan)
	assertDeployment(resumed, staged.Leaves["api"])
	assertDockerOrigin(resumed.Plan.Deployment.Artifact)
	if resumed.Plan.Deployment.Artifact != staged.Artifact {
		t.Fatal("resume replaced the staged certificate instead of verifying it")
	}

	// Both the active generation and its immediate rollback must survive pruning.
	firstArtifact := initial.Plan.Deployment.Artifact
	secondArtifact := resumed.Plan.Deployment.Artifact
	assertPrune := func(report composeReleaseReport, status string) {
		t.Helper()
		rows := make(map[string]string, len(report.Prune.Artifacts))
		for _, row := range report.Prune.Artifacts {
			rows[row.ID] = row.Status
		}
		if len(rows) != 2 || rows[firstArtifact] != status || rows[secondArtifact] != status {
			t.Fatalf("expected both deployment artifacts to be %s: %+v", status, report.Prune)
		}
	}
	assertPrune(mk(0, "prune", "--apply"), "kept")
	runCompose("stop")
	if report := mk(1, "unregister", "--project", "compose-demo"); !strings.Contains(report.Detail, "still has containers") {
		t.Fatalf("stopped containers did not guard unregister: %+v", report)
	}
	runCompose("down")
	mk(0, "unregister", "--project", "compose-demo")
	assertPrune(mk(0, "prune"), "eligible")
	assertPrune(mk(0, "prune", "--apply"), "removed")
	for _, id := range []string{firstArtifact, secondArtifact} {
		if _, err := os.Stat(filepath.Join(state, "authorities", "dev", "deployments", id)); !os.IsNotExist(err) {
			t.Fatalf("pruned deployment %q still exists: %v", id, err)
		}
	}
	mk(0, "status", "--plan", nextPlan)
}
