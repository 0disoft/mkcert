package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestManagedRetiresSharedCAOnlyAfterEveryRegisteredProject(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	call, ok := managedTestCLI(t, root, nil)
	old := ok("init", "--ecdsa").State.Current
	store, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	type projectEndpointFixture struct {
		config string
		slot   *atomic.Pointer[tls.Certificate]
	}
	register := func(id string) projectEndpointFixture {
		t.Helper()
		slot := &atomic.Pointer[tls.Certificate]{}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{}
		go server.Serve(tls.NewListener(listener, &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return slot.Load(), nil },
		}))
		t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
		host := "localhost"
		config := managedProject{
			Version: 6, ID: id, CA: "dev",
			Certificates: []managedCertificate{{ID: "web", Names: []string{host}, ECDSA: true}},
			Checks:       []managedCheck{{ID: "web-tls", Kind: "tls", Certificate: "web", Address: listener.Addr().String(), ServerName: &host}},
		}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, config); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
		return projectEndpointFixture{config: path, slot: slot}
	}
	load := func(d *managedDeployment, fixture projectEndpointFixture) {
		t.Helper()
		out := store.certificateOutput(d.Artifact, "web")
		pair, err := tls.LoadX509KeyPair(out.file, out.keyFile)
		if err != nil {
			t.Fatal(err)
		}
		fixture.slot.Store(&pair)
	}
	deploy := func(id string, fixture projectEndpointFixture) string {
		t.Helper()
		p := ok("plan", "--project", id, "--timeout", "3s")
		staged, err := call("apply", "--plan", p.PlanID)
		if err == nil || staged.Plan == nil || staged.Plan.Deployment == nil {
			t.Fatalf("expected an unpublished TLS artifact: %+v, %v", staged, err)
		}
		load(staged.Plan.Deployment, fixture)
		ok("resume", "--plan", p.PlanID)
		return p.PlanID
	}

	first := register("alpha")
	deploy("alpha", first)
	if ok("status").State.Project.ID != "alpha" {
		t.Fatal("the single-project v2.0 state format changed")
	}
	second := register("beta")
	if _, err := call("plan"); err == nil {
		t.Fatal("a multi-project deployment did not require a selector")
	}
	deploy("beta", second)
	initial := ok("status").State
	ok("prepare-ca", "--ecdsa")
	next := ok("activate-ca").State.Current
	alphaPlan := deploy("alpha", first)
	if _, err := call("plan", "--operation", "retire"); err == nil || !strings.Contains(err.Error(), "beta") {
		t.Fatalf("retirement would omit a project on the old CA: %v", err)
	}
	deploy("beta", second)
	updated := ok("status").State
	load(initial.project("alpha").Deployment, first)
	reverted := ok("rollback", "--plan", alphaPlan)
	if reverted.State.project("alpha").Deployment.Issuer != old ||
		reverted.State.project("beta").Deployment.Artifact != updated.project("beta").Deployment.Artifact {
		t.Fatal("a project rollback affected a different project's completed deployment")
	}
	if _, err := call("rollback-ca"); err == nil || !strings.Contains(err.Error(), "beta") {
		t.Fatalf("authority rolled back with a project still on its next CA: %v", err)
	}
	deploy("alpha", first)
	stale := ok("plan", "--operation", "retire")
	third := register("gamma")
	if _, err := call("apply", "--plan", stale.PlanID); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("registration did not invalidate the old retirement plan: %v", err)
	}
	deploy("gamma", third)
	current := ok("status").State
	p := ok("plan", "--operation", "retire")
	load(initial.project("beta").Deployment, second)
	blocked, err := call("apply", "--plan", p.PlanID)
	if err == nil || len(blocked.Projects) != 2 || blocked.Projects[1].Project != "beta" ||
		blocked.Projects[1].Detail == "" || blocked.State.Previous != old {
		t.Fatalf("retirement crossed a failed member: %+v, %v", blocked, err)
	}
	load(current.project("beta").Deployment, second)
	retired := ok("resume", "--plan", p.PlanID)
	if retired.State.Previous != "" || retired.State.Current != next ||
		!slices.Contains(retired.State.History, old) || len(retired.Plan.Proofs) != 3 {
		t.Fatalf("retirement did not store every project's live evidence: %+v", retired)
	}
}

func TestManagedSharedCAComposeNamespaceCannotBeReused(t *testing.T) {
	ctx := context.Background()
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"name":"shared","services":{"web":{}}}`), nil
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	call, ok := managedTestCLI(t, root, run)
	state := ok("init", "--ecdsa").State
	store, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alpha", "beta"} {
		path := filepath.Join(dir, id+".json")
		project := managedProject{
			Version: 6, ID: id, CA: "dev", Compose: "compose.yaml",
			Certificates: []managedCertificate{{ID: "web", Names: []string{"localhost"}}},
			Targets:      []managedTarget{{ID: "web", Service: "web", Certificate: "web"}},
			Checks:       []managedCheck{{ID: "web-tls", Kind: "tls", Target: "web", Certificate: "web", Address: "localhost:8443"}},
		}
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		state = ok("register", "--config", path).State
	}
	al := state.project("alpha")
	input, err := store.registeredProject(*state, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	resolved, _, err := managedComposeConfig(ctx, run, input.composeFile, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	al.Deployment = &managedDeployment{
		Artifact: newOperationID(), Issuer: state.Current, ProjectDigest: input.digest,
		Leaves: map[string]string{"web": state.Current}, ComposeFile: input.composeFile, ComposeName: resolved.name, ComposeDigest: resolved.revision,
	}
	state.setProject(al)
	if err := store.save(state); err != nil {
		t.Fatal(err)
	}
	if _, err := call("plan", "--project", "beta"); err == nil || !strings.Contains(err.Error(), "already belongs") {
		t.Fatalf("Compose namespace was allowed to overlap: %v", err)
	}
}
