package app

import (
	"context"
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
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

func TestManagedFileDeploymentAndHostProbe(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "project.json")
	manifestPath := filepath.Join(target, managedFileManifestName)
	read := func() (managedFileManifest, error) {
		var m managedFileManifest
		err := readCAState(manifestPath, &m)
		return m, err
	}
	manifest := func() managedFileManifest {
		t.Helper()
		m, err := read()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	candidate := func() (*managedFileGeneration, error) {
		m, err := read()
		if err != nil {
			return nil, err
		}
		if m.Phase == "staged" || m.Phase == "reverting" {
			return m.Staged, nil
		}
		return m.Active, nil
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		g, err := candidate()
		if err != nil || g == nil {
			return nil, fmt.Errorf("no published generation: %v", err)
		}
		files := g.Certificates["api"]
		pair, err := tls.LoadX509KeyPair(filepath.Join(target, files.CertFile), filepath.Join(target, files.KeyFile))
		return &pair, err
	}}
	server.StartTLS()
	t.Cleanup(server.Close)

	var reject atomic.Bool
	consumer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		g, err := candidate()
		if err != nil || g == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		pem, err := os.ReadFile(filepath.Join(target, g.CAFile))
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"},
		}}
		res, err := client.Get(server.URL)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer res.Body.Close()
		pin := certificate.Fingerprint(res.TLS.PeerCertificates[0].Raw)
		if reject.Load() {
			pin = strings.Repeat("0", 64)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ready", "peer_leaf_sha256": pin})
	}))
	t.Cleanup(consumer.Close)

	port := consumer.Listener.Addr().(*net.TCPAddr).Port
	host := "localhost"
	project := managed.Project{Version: 6, ID: "app", CA: "dev", FileTarget: filepath.Base(target),
		Certificates: []managed.Certificate{{ID: "api", Names: []string{host}, ECDSA: true}},
		Checks: []managed.Check{
			{ID: "api-tls", Kind: "tls", Certificate: "api", Address: server.Listener.Addr().String(), ServerName: &host},
			{ID: "app-ready", Kind: "host", Certificate: "api", Port: port, Path: "/ready"},
		},
	}
	call, ok := managedTestCLI(t, filepath.Join(dir, "state"), nil)
	register := func() {
		t.Helper()
		path := filepath.Join(dir, "config.json")
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
	}
	assertActive := func(plan managedReport) string {
		t.Helper()
		m := manifest()
		if m.Active == nil || m.Active.ID != plan.Plan.Deployment.Artifact || m.Staged != nil || m.Phase != "active" ||
			len(plan.Host) != 1 || plan.Host[0].PeerLeaf != m.Active.Certificates["api"].Leaf {
			t.Fatalf("active file generation and live proof disagree: %+v, %+v", m, plan.Host)
		}
		return m.Active.ID
	}
	ok("init", "--ecdsa")
	register()
	first := ok("plan", "--timeout", "10s")
	base := ok("apply", "--plan", first.PlanID)
	oldID := assertActive(base)

	project.Certificates[0].Names = append(project.Certificates[0].Names, "new.localhost")
	register()
	next := ok("plan", "--timeout", "10s")
	reject.Store(true)
	failed, err := call("apply", "--plan", next.PlanID)
	m := manifest()
	if err == nil || m.Active == nil || m.Active.ID != oldID || m.Staged == nil || m.Staged.ID == oldID ||
		m.Phase != "staged" || failed.Phase != "staged" || len(failed.Host) != 1 || failed.Host[0].ReasonCode != "upstream_certificate_mismatch" {
		t.Fatalf("host rejection did not leave distinct active and staged generations: %+v, %+v, %v", m, failed.Host, err)
	}
	staged := m.Staged.ID
	if err := os.Rename(filepath.Join(target, m.Staged.CAFile), filepath.Join(target, m.Staged.CAFile+".backup")); err != nil {
		t.Fatal(err)
	}
	reject.Store(false)
	if _, err := call("resume", "--plan", next.PlanID); err == nil || !strings.Contains(err.Error(), "public CA bundle") {
		t.Fatalf("resume accepted a tampered staged export: %v", err)
	}
	if err := os.Rename(filepath.Join(target, m.Staged.CAFile+".backup"), filepath.Join(target, m.Staged.CAFile)); err != nil {
		t.Fatal(err)
	}
	if id := assertActive(ok("resume", "--plan", next.PlanID)); id != staged {
		t.Fatalf("resume regenerated staged artifact: %s, wanted %s", id, staged)
	}

	reject.Store(true)
	reverting, err := call("rollback", "--plan", next.PlanID)
	m = manifest()
	if err == nil || reverting.Phase != "reverting" || m.Phase != "reverting" || m.Active == nil ||
		m.Active.ID != staged || m.Staged == nil || m.Staged.ID != oldID {
		t.Fatalf("interrupted rollback did not expose the previous generation for verification: %+v, %v", m, err)
	}
	reject.Store(false)
	restored := ok("resume", "--plan", next.PlanID)
	if m := manifest(); restored.Phase != "rolled_back" || m.Active == nil || m.Active.ID != oldID || m.Staged != nil ||
		m.Phase != "active" || len(restored.Host) != 1 || restored.Host[0].PeerLeaf != base.Host[0].PeerLeaf {
		t.Fatalf("rollback did not reactivate the original file generation: %+v, %+v", m, restored.Host)
	}
	if _, err := call("unregister", "--project", "app"); err == nil {
		t.Fatal("unregister accepted a file deployment without confirmation")
	}
	ok("unregister", "--project", "app", "--confirm-inactive")
	if m := manifest(); m.Phase != "inactive" || m.Active != nil || m.Staged != nil {
		t.Fatalf("unregister did not deactivate the manifest: %+v", m)
	}
	if _, err := os.Stat(filepath.Join(target, "generations", oldID)); err != nil {
		t.Fatalf("file consumer generations should be retained: %v", err)
	}
}

func TestManagedFileTargetRequiresDedicatedDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "project.json")
	store, err := openManagedStore(filepath.Join(dir, "state"), "dev", true)
	if err != nil {
		t.Fatal(err)
	}
	project := managed.Project{Version: 6, ID: "app", CA: "dev", FileTarget: "../outside",
		Certificates: []managed.Certificate{{ID: "api", Names: []string{"localhost"}}}}
	if _, err := prepareManagedProject(project, path, "dev"); err == nil {
		t.Fatal("accepted a file target outside the project")
	}
	project.FileTarget = "files"
	target := filepath.Join(dir, "files")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "existing"), []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.updateFileManifest(target, project.ID, true, nil); err == nil {
		t.Fatal("claimed a file target containing existing files")
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 1 || entries[0].Name() != "existing" {
		t.Fatalf("changed a foreign directory: %v, %v", entries, err)
	}
}

func TestManagedFileCommitReplayAndFirstRollback(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	config := filepath.Join(dir, "project.json")
	project := managed.Project{Version: 6, ID: "app", CA: "dev", FileTarget: "files",
		Certificates: []managed.Certificate{{ID: "api", Names: []string{"localhost"}, ECDSA: true}}}
	if err := writeCAState(config, project); err != nil {
		t.Fatal(err)
	}
	_, ok := managedTestCLI(t, stateDir, nil)
	ok("init", "--ecdsa")
	ok("register", "--config", config)
	plan := ok("plan")
	deployed := ok("apply", "--plan", plan.PlanID)
	store, err := openManagedStore(stateDir, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	// Recreate an interruption after the manifest was promoted and before
	// the authority recorded the deployment. The saved plan is verified.
	verified := *deployed.Plan
	verified.Phase = "verified"
	if err := store.savePlan(&verified); err != nil {
		t.Fatal(err)
	}
	before := *plan.State
	before.Pending = plan.PlanID
	if err := store.save(&before); err != nil {
		t.Fatal(err)
	}
	resumed := ok("resume", "--plan", plan.PlanID)
	if resumed.Phase != "complete" || resumed.State.Deployment == nil || resumed.State.Deployment.Artifact != deployed.Plan.Deployment.Artifact {
		t.Fatalf("commit replay changed the published generation: %+v", resumed)
	}
	rolledBack := ok("rollback", "--plan", plan.PlanID)
	var m managedFileManifest
	if err := readCAState(filepath.Join(dir, "files", managedFileManifestName), &m); err != nil {
		t.Fatal(err)
	}
	if rolledBack.Phase != "rolled_back" || rolledBack.State.Deployment != nil ||
		m.Phase != "inactive" || m.Active != nil || m.Staged != nil {
		t.Fatalf("first rollback left an active deployment: %+v, %+v", rolledBack.State.Deployment, m)
	}
	if _, err := os.Stat(filepath.Join(dir, "files", "generations", deployed.Plan.Deployment.Artifact)); err != nil {
		t.Fatalf("first rollback removed the generation: %v", err)
	}
}

func TestManagedHostProbeDoesNotFollowRedirectsOrReadOversizedBodies(t *testing.T) {
	var redirected atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, destination.URL, http.StatusFound)
		case "/large":
			_, _ = fmt.Fprint(w, strings.Repeat("a", runtimeProbeBodyLimit+1))
		}
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	pin := strings.Repeat("a", 64)
	results := newNodeProbeResults([]nodeProbe{
		{ID: "redirect", Entry: "api", Port: port, Path: "/redirect"},
		{ID: "large", Entry: "api", Port: port, Path: "/large"},
	}, map[string]string{"api": pin})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := verifyHostProbes(ctx, results); err == nil || redirected.Load() ||
		results[0].ReasonCode != "probe_http_error" || results[0].HTTPStatus != http.StatusFound ||
		results[1].ReasonCode != "probe_response_invalid" {
		t.Fatalf("unexpected host probe validation: %+v, %v", results, err)
	}
}
