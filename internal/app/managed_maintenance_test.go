package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/testutil"
)

func TestManagedUnregisterKeepsRegistryCompatible(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	call, ok := managedTestCLI(t, state, nil)
	ok("init", "--ecdsa")
	for _, id := range []string{"first", "second"} {
		path := filepath.Join(dir, id+".json")
		manifest := managed.Project{Version: 6, ID: id, CA: "dev", Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}}
		if err := writeCAState(path, &manifest); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
	}
	plan := ok("plan", "--project", "first")
	removed := ok("unregister", "--project", "second")
	if removed.Project != "second" || removed.State.Project == nil || removed.State.Project.ID != "first" || removed.State.Projects != nil {
		t.Fatalf("single-project wire format was lost: %+v", removed.State)
	}
	if _, err := call("apply", "--plan", plan.PlanID); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("an earlier plan did not become stale: %v", err)
	}
	applied := ok("apply", "--plan", ok("plan").PlanID)
	if _, err := call("unregister", "--project", "first"); err == nil || !strings.Contains(err.Error(), "--confirm-inactive") {
		t.Fatalf("unregister accepted unconfirmed file consumers: %v", err)
	}
	removed = ok("unregister", "--project", "first", "--confirm-inactive")
	if removed.State.Project != nil || removed.State.Deployment != nil || len(removed.State.Projects) != 0 || removed.State.Current != applied.State.Current {
		t.Fatalf("empty registry changed authority state: %+v", removed.State)
	}
	if report := ok("prune", "--apply"); len(report.Prune.Artifacts) != 1 || report.Prune.Artifacts[0].Reason != "unknown_docker_origin" {
		t.Fatalf("prune made a file consumer artifact eligible: %+v", report.Prune)
	}
	ok("register", "--config", filepath.Join(dir, "first.json"))
}

func TestManagedUnregisterRestoresFileManifestOnAuthorityWriteFailure(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	config := filepath.Join(dir, "project.json")
	project := managed.Project{Version: 6, ID: "app", CA: "dev", FileTarget: "files",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}}
	if err := writeCAState(config, project); err != nil {
		t.Fatal(err)
	}
	_, ok := managedTestCLI(t, root, nil)
	ok("init", "--ecdsa")
	ok("register", "--config", config)
	deployed := ok("apply", "--plan", ok("plan").PlanID)
	store, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "files", managedFileManifestName)
	before := testutil.ReadFile(t, manifest)
	authority := filepath.Join(store.dir, "authority.json")
	saved := authority + ".saved"
	// Deny the authority publication after loading the in-memory snapshot.
	if err := os.Rename(authority, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(authority, 0700); err != nil {
		t.Fatal(err)
	}
	state := *deployed.State
	cmd := managedCommand{project: "app", confirmInactive: true, timeout: time.Second}
	err = store.unregister(context.Background(), &state, cmd, &managedReport{})
	if err == nil || !strings.Contains(err.Error(), "authority.json") {
		t.Fatalf("authority write failure did not reach unregister: %v", err)
	}
	if state.Revision != deployed.State.Revision || state.Deployment == nil ||
		state.Deployment.Artifact != deployed.State.Deployment.Artifact || !bytes.Equal(before, testutil.ReadFile(t, manifest)) {
		t.Fatal("failed unregister changed the active authority or file manifest")
	}
	if err := os.Remove(authority); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, authority); err != nil {
		t.Fatal(err)
	}
	removed := ok("unregister", "--project", "app", "--confirm-inactive")
	var after managedFileManifest
	if err := readCAState(manifest, &after); err != nil {
		t.Fatal(err)
	}
	if removed.State.Project != nil || after.Phase != "inactive" || after.Active != nil {
		t.Fatalf("successful retry did not deactivate the project: %+v, %+v", removed.State, after)
	}
}

func TestManagedDockerBindOverlap(t *testing.T) {
	root := t.TempDir()
	artifacts := filepath.Join(root, "deployments")
	mounted := filepath.Join(artifacts, "key")
	sibling := filepath.Join(artifacts, "key-other")
	var inventory managedDockerInventory
	inventory.addBind(filepath.Join(artifacts, "KEY", "certificates"))
	if !inventory.bindsArtifact(mounted) {
		t.Fatal("a case-folded descendant bind must protect the artifact")
	}
	if inventory.bindsArtifact(sibling) {
		t.Fatal("a sibling with a shared path prefix must remain eligible")
	}
	inventory.addBind(artifacts)
	if !inventory.bindsArtifact(artifacts) || !inventory.bindsArtifact(sibling) {
		t.Fatal("an explicit bind on an indexed ancestor must protect its descendants")
	}
}

func TestManagedPruneProtectsPlansAndDockerMounts(t *testing.T) {
	stateDir := t.TempDir()
	_, ok := managedTestCLI(t, stateDir, nil)
	initial := ok("init", "--ecdsa")
	store, err := openManagedStore(stateDir, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	state := *initial.State
	path := filepath.Join(t.TempDir(), "project.json")
	digest := certificate.Fingerprint([]byte("manifest"))
	active, reused, rollback, earlierRollback := newOperationID(), newOperationID(), newOperationID(), newOperationID()
	staged, overlap := newOperationID(), newOperationID()
	old, mounted, unknown, other, custom := newOperationID(), newOperationID(), newOperationID(), newOperationID(), newOperationID()
	for _, id := range []string{active, reused, rollback, earlierRollback, staged, overlap, old, mounted, unknown, other, custom} {
		cert := store.certificateOutput(id, "web")
		if err := os.MkdirAll(filepath.Dir(cert.keyFile), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cert.keyFile, []byte("test key"), 0600); err != nil {
			t.Fatal(err)
		}
		if id != unknown {
			origin := managedArtifactOrigin{Version: 1, Engine: "engine-a"}
			if id == other {
				origin.Engine = "engine-b"
			}
			if err := writeCAState(store.originPath(id), &origin); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(store.artifact(custom), "user-file"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	deployment := func(id string) *managed.Deployment {
		return &managed.Deployment{Artifact: id, Issuer: state.Current, Leaves: map[string]string{"web": digest}, ProjectDigest: digest}
	}
	d := deployment(active)
	d.CertificateArtifacts = map[string]string{"web": reused}
	state.Revision = 3
	state.SetProject(managed.ProjectState{Registration: managed.Registration{ID: "web", Config: path, Digest: digest}, Deployment: d})
	completed := managedPlan{Version: 1, ID: newOperationID(), Kind: "deploy", Phase: "complete", Revision: 2,
		Project: "web", Digest: digest, Current: state.Current, Timeout: time.Second, Previous: deployment(rollback), Deployment: d}
	if err := store.savePlan(&completed); err != nil {
		t.Fatal(err)
	}
	earlier := managedPlan{Version: 1, ID: newOperationID(), Kind: "deploy", Phase: "complete", Revision: 1,
		Project: "web", Digest: digest, Current: state.Current, Timeout: time.Second, Previous: deployment(earlierRollback), Deployment: deployment(rollback)}
	if err := store.savePlan(&earlier); err != nil {
		t.Fatal(err)
	}
	pending := managedPlan{Version: 1, ID: newOperationID(), Kind: "deploy", Phase: "staged", Revision: 3,
		Project: "web", Digest: digest, Current: state.Current, Timeout: time.Second, Previous: d, Deployment: deployment(staged), Overlap: deployment(overlap)}
	if err := store.savePlan(&pending); err != nil {
		t.Fatal(err)
	}
	state.Pending = pending.ID
	if err := store.save(&state); err != nil {
		t.Fatal(err)
	}

	containerID := certificate.Fingerprint([]byte("stopped container"))
	inspections := 0
	mountOnInspection := 0
	runDocker := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		switch strings.Join(args[:2], " ") {
		case "info --format":
			return []byte("engine-a\n"), nil
		case "container ls":
			if !strings.Contains(strings.Join(args, " "), "--all") {
				t.Fatal("inspection excluded stopped containers")
			}
			inspections++
			return []byte(containerID + "\n"), nil
		case "container inspect":
			mounts := []map[string]string{{"Type": "bind", "Source": filepath.Dir(store.certificateOutput(mounted, "web").file)}}
			if inspections == mountOnInspection {
				mounts = append(mounts, map[string]string{"Type": "bind", "Source": strings.ToUpper(filepath.Dir(store.artifact(old)))})
			}
			return json.Marshal(map[string]any{"ID": containerID, "Mounts": mounts})
		default:
			t.Fatalf("unexpected Docker command: %v", args)
			return nil, nil
		}
	}
	prune := func(docker composeCommand, flags ...string) (managedReport, error) {
		t.Helper()
		return invokeManagedWithDocker(t, nil, docker, append([]string{"prune", "--state", stateDir, "--ca", "dev"}, flags...)...)
	}
	assertPrune := func(report managedReport, err error, eligibleStatus string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{active: "active_deployment", reused: "active_deployment", rollback: "recoverable_plan", earlierRollback: "recoverable_plan",
			staged: "recoverable_plan", overlap: "recoverable_plan", old: "unreferenced", mounted: "docker_bind_mount",
			unknown: "unknown_docker_origin", other: "different_docker_engine", custom: "unrecognized_artifact"}
		if report.Prune == nil || len(report.Prune.Artifacts) != len(want) {
			t.Fatalf("unexpected prune report: %+v", report.Prune)
		}
		for _, row := range report.Prune.Artifacts {
			status := "kept"
			if row.ID == old {
				status = eligibleStatus
			}
			if row.Status != status || row.Reason != want[row.ID] {
				t.Fatalf("unexpected prune result: %+v", row)
			}
		}
	}
	_, err = invokeManaged(t, nil, "unregister", "--state", stateDir, "--ca", "dev", "--project", "web", "--confirm-inactive")
	if err == nil || !strings.Contains(err.Error(), "pending plan") {
		t.Fatalf("unregister ignored the pending plan: %v", err)
	}
	preview, err := prune(runDocker)
	assertPrune(preview, err, "eligible")
	if _, err := os.Stat(store.artifact(old)); err != nil {
		t.Fatal(err)
	}
	failure, err := prune(func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("docker offline") }, "--apply")
	if err == nil || failure.Prune == nil || !strings.Contains(failure.Prune.DockerError, "docker offline") {
		t.Fatalf("cleanup did not fail closed: %+v, %v", failure.Prune, err)
	}
	mountOnInspection = inspections + 2
	lateMount, err := prune(runDocker, "--apply")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range lateMount.Prune.Artifacts {
		if row.ID == old && (row.Status != "kept" || row.Reason != "docker_bind_mount") {
			t.Fatalf("cleanup ignored a mount that appeared after the first scan: %+v", row)
		}
	}
	if _, err := os.Stat(store.artifact(old)); err != nil {
		t.Fatal(err)
	}
	applied, err := prune(runDocker, "--apply")
	assertPrune(applied, err, "removed")
	if inspections != 5 {
		t.Fatalf("expected preview and both apply mount inspections, got %d", inspections)
	}
	if _, err := os.Stat(store.artifact(old)); !os.IsNotExist(err) {
		t.Fatalf("unreferenced artifact was not removed: %v", err)
	}
	if _, err := os.Stat(store.planPath(completed.ID)); err != nil {
		t.Fatalf("prune removed plan history: %v", err)
	}
	state.Pending = ""
	if err := store.save(&state); err != nil {
		t.Fatal(err)
	}
	// A prior Compose deployment can remain mounted after a switch to file delivery.
	historical := completed
	historical.ID, historical.Deployment = newOperationID(), deployment(mounted)
	historical.Deployment.ComposeFile = filepath.Join(filepath.Dir(path), "compose.yaml")
	historical.Deployment.ComposeName, historical.Deployment.ComposeDigest = "web-compose", digest
	if err := store.savePlan(&historical); err != nil {
		t.Fatal(err)
	}
	_, err = invokeManagedWithDocker(t, nil, runDocker, "unregister", "--state", stateDir, "--ca", "dev", "--project", "web", "--confirm-inactive")
	if err == nil || !strings.Contains(err.Error(), "still has a Docker bind mount") {
		t.Fatalf("unregister ignored a historical Compose mount: %v", err)
	}
	state.Next = certificate.Fingerprint([]byte("next CA"))
	if err := store.save(&state); err != nil {
		t.Fatal(err)
	}
	_, err = invokeManaged(t, nil, "unregister", "--state", stateDir, "--ca", "dev", "--project", "web", "--confirm-inactive")
	if err == nil || !strings.Contains(err.Error(), "active managed operation") {
		t.Fatalf("unregister ignored the CA rotation: %v", err)
	}
}

func TestManagedComposeOriginPreservesUncertainMounts(t *testing.T) {
	store := managedStore{dir: t.TempDir()}
	known, legacy := newOperationID(), newOperationID()
	for _, id := range []string{known, legacy} {
		if err := os.MkdirAll(store.artifact(id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.initializeArtifactOrigin(known); err != nil {
		t.Fatal(err)
	}
	d := managed.Deployment{Artifact: known, CertificateArtifacts: map[string]string{"legacy": legacy}}
	for _, step := range []struct {
		engine    string
		uncertain bool
	}{{"engine-a", false}, {"engine-b", true}, {"engine-a", true}} {
		store.docker = &managedDocker{run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte(step.engine + "\n"), nil
		}}
		if err := store.recordComposeUse(context.Background(), d, time.Second); err != nil {
			t.Fatal(err)
		}
		origin, err := store.artifactOrigin(known)
		if err != nil || origin.Engine != "engine-a" || origin.Uncertain != step.uncertain {
			t.Fatalf("unexpected origin after use on %s: %+v, %v", step.engine, origin, err)
		}
	}
	if _, err := store.artifactOrigin(legacy); !os.IsNotExist(err) {
		t.Fatalf("Compose assigned provenance to a legacy artifact: %v", err)
	}
}
