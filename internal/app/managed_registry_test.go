package app

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/testutil"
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
		hook   *atomic.Pointer[func() error]
	}
	verifierPath := filepath.Join(dir, "verifier.key")
	verifier, err := generateManagedVerifier(verifierPath)
	if err != nil {
		t.Fatal(err)
	}
	register := func(id string) projectEndpointFixture {
		t.Helper()
		slot := &atomic.Pointer[tls.Certificate]{}
		hook := &atomic.Pointer[func() error]{}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{}
		go server.Serve(tls.NewListener(listener, &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if f := hook.Load(); f != nil {
					if err := (*f)(); err != nil {
						return nil, err
					}
				}
				return slot.Load(), nil
			},
		}))
		t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
		host := "localhost"
		config := managed.Project{
			Version: 6, ID: id, CA: "dev",
			Certificates: []managed.Certificate{{ID: "web", Names: []string{host}, ECDSA: true}},
			Checks:       []managed.Check{{ID: "web-tls", Kind: "tls", Certificate: "web", Address: listener.Addr().String(), ServerName: &host}},
		}
		if id == "gamma" {
			config.Checks = append(config.Checks, managed.Check{ID: "remote", Kind: "external_tls", Certificate: "web",
				Address: listener.Addr().String(), ServerName: &host, VerifierKey: verifier})
		}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, config); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
		return projectEndpointFixture{config: path, slot: slot, hook: hook}
	}
	load := func(d *managed.Deployment, fixture projectEndpointFixture) {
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
	load(initial.LookupProject("alpha").Deployment, first)
	reverted := ok("rollback", "--plan", alphaPlan)
	if reverted.State.LookupProject("alpha").Deployment.Issuer != old ||
		reverted.State.LookupProject("beta").Deployment.Artifact != updated.LookupProject("beta").Deployment.Artifact {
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
	p := ok("plan", "--operation", "retire", "--parallel", "2", "--timeout", "6s")
	prove := func() managedReport {
		t.Helper()
		proofDir := t.TempDir()
		challenge, proof := filepath.Join(proofDir, "challenge.json"), filepath.Join(proofDir, "proof.json")
		ok("challenge", "--plan", p.PlanID, "--project", "gamma", "--check", "remote", "--out", challenge)
		if _, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", verifierPath, "--out", proof); err != nil {
			t.Fatal(err)
		}
		return ok("submit", "--plan", p.PlanID, "--proof", proof)
	}
	prove()
	load(initial.LookupProject("alpha").Deployment, first)
	load(initial.LookupProject("beta").Deployment, second)
	blocked, err := call("apply", "--plan", p.PlanID)
	if err == nil || len(blocked.Projects) != 3 || blocked.Projects[0].Project != "alpha" || blocked.Projects[0].Detail == "" ||
		blocked.Projects[1].Project != "beta" || blocked.Projects[1].Detail == "" ||
		blocked.Projects[2].Project != "gamma" || blocked.Projects[2].TLS == nil || blocked.Projects[2].TLS.Status != "verified" ||
		blocked.State.Previous != old || blocked.Phase != "planned" || blocked.Trust != nil {
		t.Fatalf("retirement crossed a failed member: %+v, %v", blocked, err)
	}
	load(current.LookupProject("alpha").Deployment, first)
	load(current.LookupProject("beta").Deployment, second)

	// While both read-only checks are inside their TLS handshakes, change the
	// first project's configuration, after it was checked for the first time.
	firstManifest := testutil.ReadFile(t, first.config)
	alphaStarted, betaStarted := make(chan struct{}, 1), make(chan struct{}, 1)
	rendezvous := func(project, peer chan struct{}) error {
		project <- struct{}{}
		select {
		case <-peer:
			return nil
		case <-time.After(2 * time.Second):
			return errors.New("TLS checks did not overlap")
		}
	}
	alphaProbe := sync.OnceValue(func() error {
		if err := rendezvous(alphaStarted, betaStarted); err != nil {
			return err
		}
		return os.WriteFile(first.config, []byte("{}"), 0600)
	})
	betaProbe := sync.OnceValue(func() error { return rendezvous(betaStarted, alphaStarted) })
	first.hook.Store(&alphaProbe)
	second.hook.Store(&betaProbe)
	drift, err := call("resume", "--plan", p.PlanID)
	first.hook.Store(nil)
	second.hook.Store(nil)
	if err == nil || !strings.Contains(err.Error(), "alpha") || drift.Trust != nil || drift.Phase != "planned" ||
		drift.State.Previous != old || len(drift.Projects) != 3 || drift.Projects[0].TLS == nil || drift.Projects[0].TLS.Status != "verified" ||
		drift.Projects[1].TLS == nil || drift.Projects[1].TLS.Status != "verified" {
		t.Fatalf("concurrent health checks did not complete before drift blocked removal: %+v, %v", drift, err)
	}
	if err := os.WriteFile(first.config, firstManifest, 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancelDuringProbe := func() error {
		cancel()
		return nil
	}
	first.hook.Store(&cancelDuringProbe)
	command := managedCommand{action: "resume", root: root, authority: "dev", planID: p.PlanID}
	var canceled managedReport
	err = command.execute(ctx, nil, nil, &canceled)
	first.hook.Store(nil)
	if !errors.Is(err, context.Canceled) || canceled.Trust != nil || canceled.Phase != "planned" || canceled.State.Previous != old {
		t.Fatalf("cancellation crossed into trust removal: %+v, %v", canceled, err)
	}

	// A valid signed observation can expire while the project probes are
	// running. Age the stored fixture and re-sign it with the enrolled test key.
	withProof, err := store.loadPlan(p.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	var signer managedVerifierSecret
	if err := readCAState(verifierPath, &signer); err != nil {
		t.Fatal(err)
	}
	evidence := withProof.Evidence["gamma/remote"]
	expires := time.Now().UTC().Add(3 * time.Second)
	evidence.Challenge.Expires = expires
	evidence.Challenge.Issued = expires.Add(-managedChallengeLifetime)
	evidence.Proof.Observation.Challenge = evidence.Challenge
	evidence.Proof.Observation.At = evidence.Challenge.Issued
	message, err := evidence.Proof.Observation.signingBytes()
	if err != nil {
		t.Fatal(err)
	}
	evidence.Proof.Signature = ed25519.Sign(ed25519.NewKeyFromSeed(signer.Seed), message)
	withProof.Evidence["gamma/remote"] = evidence
	if err := store.savePlan(&withProof); err != nil {
		t.Fatal(err)
	}
	waitForExpiry := func() error {
		<-time.After(time.Until(expires))
		return nil
	}
	first.hook.Store(&waitForExpiry)
	expired, err := call("resume", "--plan", p.PlanID)
	first.hook.Store(nil)
	if err == nil || !strings.Contains(err.Error(), "expired") || expired.Trust != nil || expired.Phase != "planned" ||
		expired.State.Previous != old || len(expired.Projects) != 3 || expired.Projects[0].TLS == nil || expired.Projects[0].TLS.Status != "verified" {
		t.Fatalf("expired proof crossed into trust removal: %+v, %v", expired, err)
	}
	prove()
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
		project := managed.Project{
			Version: 6, ID: id, CA: "dev", Compose: "compose.yaml",
			Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}}},
			Targets:      []managed.Target{{ID: "web", Service: "web", Certificate: "web"}},
			Checks:       []managed.Check{{ID: "web-tls", Kind: "tls", Target: "web", Certificate: "web", Address: "localhost:8443"}},
		}
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		state = ok("register", "--config", path).State
	}
	al := state.LookupProject("alpha")
	input, err := store.registeredProject(*state, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	resolved, _, err := managedComposeConfig(ctx, run, input.composeFile, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	al.Deployment = &managed.Deployment{
		Artifact: newOperationID(), Issuer: state.Current, ProjectDigest: input.digest,
		Leaves: map[string]string{"web": state.Current}, ComposeFile: input.composeFile, ComposeName: resolved.name, ComposeDigest: resolved.revision,
	}
	state.SetProject(al)
	if err := store.save(state); err != nil {
		t.Fatal(err)
	}
	if _, err := call("plan", "--project", "beta"); err == nil || !strings.Contains(err.Error(), "already belongs") {
		t.Fatalf("Compose namespace was allowed to overlap: %v", err)
	}
}

func TestManagedLegacyRegistrationRejectsAnOwnedComposeNamespace(t *testing.T) {
	dir, legacyCA := setupIssuance(t)
	dir = canonicalManagedTestDir(t, dir)
	legacy := filepath.Join(dir, "legacy.json")
	writeTestProject(t, legacy, projectConfig{SchemaVersion: 1, Entries: []projectEntry{{
		ID: "web", Names: []string{"localhost"}, ECDSA: true, CertFile: "web.pem", KeyFile: "web-key.pem",
	}}})
	if _, err := runProjectCLI("-config", legacy); err != nil {
		t.Fatal(err)
	}
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if slices.Contains(args, filepath.Join(dir, "separate.yaml")) {
			return []byte(`{"name":"separate","services":{"web":{}}}`), nil
		}
		return []byte(`{"name":"shared","services":{"web":{}}}`), nil
	}
	root := filepath.Join(dir, "state")
	call, ok := managedTestCLI(t, root, run)
	ok("init", "--from-caroot", legacyCA)
	config := func(id, compose string) string {
		t.Helper()
		path := filepath.Join(dir, id+".json")
		project := managed.Project{Version: 6, ID: id, CA: "dev", Compose: compose,
			Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}},
			Targets:      []managed.Target{{ID: "web", Service: "web", Certificate: "web"}},
			Checks:       []managed.Check{{ID: "tls", Kind: "tls", Certificate: "web", Target: "web", Address: "localhost:8443"}},
		}
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first := ok("register", "--config", config("alpha", "shared.yaml"), "--legacy", legacy)
	if first.State.Deployment.ComposeName != "shared" {
		t.Fatalf("first import did not claim the Compose namespace: %+v", first.State.Deployment)
	}
	if _, err := call("register", "--config", config("beta", "shared.yaml"), "--legacy", legacy); err == nil ||
		!strings.Contains(err.Error(), "already belongs to managed project \"alpha\"") {
		t.Fatalf("legacy registration accepted an already-owned Compose namespace: %v", err)
	}
	observed := ok("status")
	if observed.State.Revision != first.State.Revision || !slices.Equal(observed.State.ProjectIDs(), []string{"alpha"}) {
		t.Fatalf("conflicting import modified the registry: %+v", observed.State)
	}
	store, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(store.artifact("")); err != nil || len(entries) != 1 {
		t.Fatalf("conflicting import created an artifact: %v, %v", entries, err)
	}
	separate := ok("register", "--config", config("beta", "separate.yaml"), "--legacy", legacy)
	if separate.State.LookupProject("beta").Deployment.ComposeName != "separate" {
		t.Fatalf("independent Compose namespace was not registered: %+v", separate.State)
	}
}
