package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

func v3Command(t *testing.T, root string, run composeCommand, action string, args ...string) (managedResponse, error) {
	t.Helper()
	cmd, err := parseManagedCommand(append([]string{action, "--ca", "dev", "--state", root}, args...), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = cmd.run(&buf, run, nil)
	var r managedResponse
	if decodeErr := json.Unmarshal(buf.Bytes(), &r); decodeErr != nil || r.Version != 3 || r.Operation != action {
		t.Fatalf("invalid v3 report: %s (%v, %v)", buf.String(), decodeErr, err)
	}
	return r, err
}
func v3OK(t *testing.T, root, action string, args ...string) managedResponse {
	t.Helper()
	r, err := v3Command(t, root, nil, action, args...)
	if err != nil {
		t.Fatalf("%s %v: %v", action, args, err)
	}
	return r
}

func TestManagedV3SharedAuthority(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	verifier, err := invokeManaged(t, nil, "verifier-keygen", "--out", filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alpha", "beta", "gamma"} {
		path := filepath.Join(dir, id+".json")
		cfg := managed.Project{Version: 7, ID: id, CA: "dev", Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}, {ID: "extra", Names: []string{"extra.localhost"}, ECDSA: true}},
			Deployments: []managed.Destination{{ID: "one", Kind: "file", Directory: id + "-one", Certificates: []string{"web"}}, {ID: "two", Kind: "file", Directory: id + "-two", Certificates: []string{"web", "extra"}}},
			Checks:      []managed.Check{{ID: "remote", Deployment: "one", Kind: "external_tls", Certificate: "web", Address: "localhost:8443", VerifierKey: verifier.VerifierKey}}}
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	plan := v3OK(t, root, "plan", "--project", "gamma")
	stale := v3OK(t, root, "plan", "--project", "gamma")
	for _, id := range []string{"alpha", "beta"} {
		p := v3OK(t, root, "plan", "--project", id, "--require-external-tls")
		wait, err := v3Command(t, root, nil, "apply", "--plan", p.PlanID)
		if !errors.Is(err, errManagedExternalVerificationRequired) || wait.Authority.Projects[id].Pending != p.PlanID {
			t.Fatalf("not waiting for %s: %+v %v", id, wait, err)
		}
	}
	done := v3OK(t, root, "apply", "--plan", plan.PlanID)
	if done.Plan.Version != 3 || done.Authority.Projects["gamma"].Deployment == nil {
		t.Fatal("unrelated project did not commit")
	}
	if _, err := v3Command(t, root, nil, "apply", "--plan", stale.PlanID); err == nil {
		t.Fatal("stale plan accepted")
	}
	if _, err := v3Command(t, root, nil, "prepare-ca", "--ecdsa"); err == nil {
		t.Fatal("rotation crossed pending reservations")
	}
	var first, second managedFileManifest
	for name, m := range map[string]*managedFileManifest{"one": &first, "two": &second} {
		if err := readCAState(filepath.Join(dir, "gamma-"+name, managedFileManifestName), m); err != nil {
			t.Fatal(err)
		}
	}
	if first.Active == nil || second.Active == nil || len(first.Active.Certificates) != 1 || len(second.Active.Certificates) != 2 || first.Active.Certificates["web"].Leaf != second.Active.Certificates["web"].Leaf {
		t.Fatal("wrong generation or publication scope")
	}
	if _, err := os.Stat(filepath.Join(dir, "gamma-one", "generations", first.Active.ID, "extra")); !os.IsNotExist(err) {
		t.Fatal("unexpected private key directory")
	}
	for _, id := range []string{"alpha", "beta"} {
		pending := done.Authority.Projects[id].Pending
		challenge := filepath.Join(dir, id+".challenge")
		v3OK(t, root, "challenge", "--plan", pending, "--project", id, "--check", "remote", "--out", challenge)
		var c managedChallenge
		if err := readCAState(challenge, &c); err != nil || c.Version != 3 || c.DeploymentID != "one" || c.ProjectRevision != done.Authority.Projects[id].Revision || !c.validAt(time.Now()) {
			t.Fatalf("bad challenge: %+v %v", c, err)
		}
		v3OK(t, root, "rollback", "--plan", pending)
	}
	v3OK(t, root, "rollback", "--plan", plan.PlanID)
	for _, name := range []string{"one", "two"} {
		var m managedFileManifest
		if err := readCAState(filepath.Join(dir, "gamma-"+name, managedFileManifestName), &m); err != nil || m.Phase != "inactive" || m.Active != nil {
			t.Fatalf("rollback: %+v %v", m, err)
		}
	}
}

func TestManagedV3Upgrade(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "v2")
	dest := filepath.Join(dir, "v3")
	_, ok := managedTestCLI(t, root, nil)
	original := ok("init", "--ecdsa")
	cfg := managed.Project{Version: 6, ID: "web", CA: "dev", Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}, FileTarget: "files"}
	path := filepath.Join(dir, "project.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	ok("register", "--config", path)
	current := ok("apply", "--plan", ok("plan").PlanID)
	v3OK(t, root, "upgrade", "--check")
	v3OK(t, root, "upgrade", "--out", dest)
	v3OK(t, root, "upgrade", "--out", dest)
	checked := v3OK(t, dest, "upgrade", "--verify")
	if checked.Authority.Current != original.State.Current || checked.Authority.Projects["web"].Deployment.Artifact != current.State.Deployment.Artifact {
		t.Fatal("identity changed")
	}
	if _, err := v3Command(t, root, nil, "status"); err == nil {
		t.Fatal("old authority still writable")
	}
	v3OK(t, dest, "upgrade", "--revert")
	if ok("status").State.Current != original.State.Current {
		t.Fatal("wrong reverted CA")
	}
	dest = filepath.Join(dir, "another")
	v3OK(t, root, "upgrade", "--out", dest)
	v3OK(t, dest, "apply", "--plan", v3OK(t, dest, "plan").PlanID)
	if _, err := v3Command(t, dest, nil, "upgrade", "--revert"); err == nil {
		t.Fatal("reverted after v3 commit")
	}
}

func TestManagedV3MixedDeployment(t *testing.T) {
	dir := canonicalManagedTestDir(t, t.TempDir())
	root := filepath.Join(dir, "state")
	runtime, run := rollbackComposeFixture(t, filepath.Join(dir, "compose.yaml"))
	cfg := managed.Project{Version: 7, ID: "app", CA: "dev",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost", "127.0.0.1"}, ECDSA: true}},
		Deployments: []managed.Destination{
			{ID: "local", Kind: "file", Directory: "local-tls", Certificates: []string{"web"}},
			{ID: "gateway", Kind: "compose", File: "compose.yaml", Bindings: []managed.Target{{ID: "proxy", Service: "web", Certificate: "web"}}},
		},
		Checks: []managed.Check{{ID: "live", Kind: "tls", Deployment: "gateway", Certificate: "web", Target: "proxy", Address: runtime.address}},
	}
	path := filepath.Join(dir, "project.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	cmd := func(action string, args ...string) managedResponse {
		t.Helper()
		r, err := v3Command(t, root, run, action, args...)
		if err != nil {
			t.Fatal(action, err)
		}
		return r
	}
	cmd("init", "--ecdsa")
	cmd("register", "--config", path)
	deploy := func() managedResponse { return cmd("apply", "--plan", cmd("plan").PlanID) }
	first := deploy()
	verify := func(r managedResponse) {
		t.Helper()
		var m managedFileManifest
		if err := readCAState(filepath.Join(dir, "local-tls", managedFileManifestName), &m); err != nil {
			t.Fatal(err)
		}
		d := r.Authority.Projects["app"].Deployment
		if d == nil || len(d.Destinations) != 2 || m.Active == nil || m.Active.ID != d.Artifact || m.Active.Certificates["web"].Leaf != certificate.Fingerprint(runtime.pair.Load().Certificate[0]) || r.TLS == nil || r.TLS.Status != "verified" {
			t.Fatalf("inconsistent deployment: %+v", r)
		}
	}
	verify(first)
	updates := runtime.updates.Load()
	offline, err := v3Command(t, root, func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("docker offline") }, "diff")
	if err != nil || offline.Diff.Unknown != 1 || offline.Diff.Deployments[1].Detail == "" {
		t.Fatalf("uncertain impact: %+v %v", offline.Diff, err)
	}
	preview := cmd("diff", "--deployment", "gateway").Diff
	if preview.Reuse != 1 || len(preview.Deployments) != 1 || preview.Deployments[0].Action != "unchanged" || runtime.updates.Load() != updates {
		t.Fatalf("unexpected compose impact: %+v", preview)
	}
	if cmd("doctor", "--all").Doctor.Healthy != 1 {
		t.Fatal("healthy deployment not recognized")
	}
	if ids := cmd("status", "--project", "app", "--deployment", "local").Authority.Projects["app"].Deployment.Destinations; len(ids) != 1 || ids[0] != "local" {
		t.Fatal(ids)
	}
	second := deploy()
	verify(second)
	restored := cmd("rollback", "--plan", second.PlanID)
	verify(restored)
	if restored.Authority.Projects["app"].Deployment.Artifact != first.Authority.Projects["app"].Deployment.Artifact {
		t.Fatal("original generation not restored")
	}
	plan := cmd("plan").PlanID
	before := runtime.updates.Load()
	fileOnly := cmd("apply", "--plan", plan, "--deployment", "local")
	if runtime.updates.Load() != before || fileOnly.Plan.Rollout["gateway"] != "pending" {
		t.Fatal("file stage touched Compose")
	}
	store, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(store.artifact(first.Authority.Projects["app"].Deployment.Artifact), "compose.json")
	if err := os.Rename(override, override+".offline"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range [][]string{nil, {"--deployment", "local"}} {
		args := append([]string{"--plan", plan, "--operation", "rollback"}, scope...)
		preview := cmd("diff", args...).Diff
		if preview.Affected != 1 || preview.Recovery.ArtifactStatus != "available" || len(preview.Recovery.Blockers) != 0 {
			t.Errorf("file rollback %v should not need Compose: %+v", scope, preview.Recovery)
		}
	}
	cmd("rollback", "--plan", plan, "--deployment", "local")
	if err := os.Rename(override+".offline", override); err != nil {
		t.Fatal(err)
	}
	if runtime.updates.Load() != before {
		t.Fatal("file rollback touched Compose")
	}
	candidate := filepath.Join(store.artifact(fileOnly.Plan.Staged.Artifact), "compose.json")
	if err := os.Rename(candidate, candidate+".offline"); err != nil {
		t.Fatal(err)
	}
	resumePreview := func(target string) *recoveryPreview {
		t.Helper()
		return cmd("diff", "--plan", plan, "--operation", "resume", "--deployment", target).Diff.Recovery
	}
	if local := resumePreview("local"); local.ArtifactStatus != "available" || len(local.Blockers) != 0 {
		t.Errorf("file resume should not require the candidate override: %+v", local)
	}
	if gateway := resumePreview("gateway"); gateway.ArtifactStatus != "unavailable" || len(gateway.Blockers) == 0 {
		t.Fatal("Compose resume missing its override was not blocked")
	}
	resumed := cmd("resume", "--plan", plan, "--deployment", "local")
	if resumed.Plan.Rollout["local"] != "verified" || resumed.Plan.Rollout["gateway"] != "pending" || runtime.updates.Load() != before {
		t.Fatal("file resume did not stay within its target")
	}
	if err := os.Rename(candidate+".offline", candidate); err != nil {
		t.Fatal(err)
	}
	cmd("rollback", "--plan", plan, "--deployment", "local")
	cmd("resume", "--plan", plan, "--deployment", "gateway")
	if err := os.Rename(override, override+".offline"); err != nil {
		t.Fatal(err)
	}
	composePreview := cmd("diff", "--plan", plan, "--operation", "rollback", "--deployment", "gateway").Diff.Recovery
	if composePreview.ArtifactStatus != "unavailable" || len(composePreview.Blockers) == 0 {
		t.Fatalf("Compose rollback must require its override: %+v", composePreview)
	}
	if err := os.Rename(override+".offline", override); err != nil {
		t.Fatal(err)
	}
	cmd("rollback", "--plan", plan, "--deployment", "gateway")
	if runtime.updates.Load() != before+2 {
		t.Fatal("Compose target not applied and restored")
	}
	verify(cmd("resume", "--plan", plan))
	rollback := cmd("rollback", "--plan", plan)
	if rollback.Authority.Projects["app"].Deployment.Artifact != first.Authority.Projects["app"].Deployment.Artifact {
		t.Fatal("wrong rollout baseline")
	}

	next := cmd("plan").PlanID
	gateway := cmd("apply", "--plan", next, "--deployment", "gateway")
	stagedOverride := filepath.Join(store.artifact(gateway.Plan.Staged.Artifact), "compose.json")
	if err := os.Rename(stagedOverride, stagedOverride+".offline"); err != nil {
		t.Fatal(err)
	}
	updatesBeforeResume := runtime.updates.Load()
	for _, scope := range [][]string{{"--deployment", "gateway"}, nil} {
		args := append([]string{"--plan", next, "--operation", "resume"}, scope...)
		recovery := cmd("diff", args...).Diff.Recovery
		if recovery.ArtifactStatus != "available" || len(recovery.Blockers) != 0 {
			t.Errorf("verified gateway should not require another Compose update %v: %+v", scope, recovery)
		}
		result := cmd("resume", append([]string{"--plan", next}, scope...)...)
		if len(scope) == 0 {
			verify(result)
		} else if result.Plan.Rollout["local"] != "pending" {
			t.Fatal("repeating the gateway advanced the file target")
		}
		if runtime.updates.Load() != updatesBeforeResume {
			t.Fatal("resume reapplied the verified gateway")
		}
	}
	if err := os.Rename(stagedOverride+".offline", stagedOverride); err != nil {
		t.Fatal(err)
	}
}

func TestManagedV3ConcurrentPublish(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	plans := map[string]string{}
	for _, id := range []string{"alpha", "beta"} {
		cfg := managed.Project{Version: 7, ID: id, CA: "dev",
			Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}},
			Deployments:  []managed.Destination{{ID: "local", Kind: "file", Directory: id, Certificates: []string{"web"}}},
		}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
		plans[id] = v3OK(t, root, "plan", "--project", id).PlanID
	}
	t.Run("apply", func(t *testing.T) {
		for id, plan := range plans {
			t.Run(id, func(t *testing.T) {
				t.Parallel()
				v3OK(t, root, "apply", "--plan", plan)
			})
		}
	})
	state := v3OK(t, root, "status").Authority
	for id, plan := range plans {
		slot := state.Projects[id]
		if slot.Pending != "" || slot.Last != plan || slot.Deployment == nil {
			t.Fatalf("lost %s publication: %+v", id, slot)
		}
	}
}

func TestManagedV3ProjectLockIsolation(t *testing.T) {
	root := t.TempDir()
	v3OK(t, root, "init", "--ecdsa")
	store, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	lock := func(id string) (func(), error) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		return store.commandLock(ctx, managedCommand{action: "plan", project: id})
	}
	release, err := lock("alpha")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	other, err := lock("beta")
	if err != nil {
		t.Fatal(err)
	}
	defer other()
	if unlock, err := lock("alpha"); err == nil {
		unlock()
		t.Fatal("concurrent write to same project allowed")
	}
}
