package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func TestManagedProgressiveFiles(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	key, err := invokeManaged(t, nil, "verifier-keygen", "--out", filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := managed.Project{Version: 7, ID: "app", CA: "dev", Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}},
		Checks: []managed.Check{{ID: "remote", Kind: "external_tls", Deployment: "east", Certificate: "web", Address: "localhost:8443", VerifierKey: key.VerifierKey}}}
	for _, id := range []string{"east", "west", "canary"} {
		cfg.Deployments = append(cfg.Deployments, managed.Destination{ID: id, Kind: "file", Directory: id, Certificates: []string{"web"}})
	}
	path := filepath.Join(dir, "app.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "register", "--config", path)
	plan := v3OK(t, root, "plan").PlanID
	step := func(action, id string) managedResponse {
		t.Helper()
		return v3OK(t, root, action, "--plan", plan, "--deployment", id)
	}
	manifest := func(id string) managedFileManifest {
		t.Helper()
		var m managedFileManifest
		if err := readCAState(filepath.Join(dir, id, managedFileManifestName), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if r, err := v3Command(t, root, nil, "apply", "--plan", plan, "--deployment", "bad"); err == nil || r.Authority.Projects["app"].Pending != "" {
		t.Fatal("reserved an invalid target")
	}
	first := step("apply", "canary")
	candidate := first.Plan.Staged.Artifact
	if first.Phase != "staged" || first.Plan.Rollout["east"] != "pending" || first.Plan.Rollout["canary"] != "verified" || manifest("canary").Staged.ID != candidate || first.Authority.Projects["app"].Deployment != nil {
		t.Fatal("early promotion")
	}
	if _, err := os.Stat(filepath.Join(dir, "west")); !os.IsNotExist(err) {
		t.Fatal("untouched directory claimed")
	}
	step("resume", "east")
	// A failed restore must not be silently turned into a forward deployment.
	manifestPath := filepath.Join(dir, "canary", managedFileManifestName)
	if err := os.Rename(manifestPath, manifestPath+".saved"); err != nil {
		t.Fatal(err)
	}
	interrupted, err := v3Command(t, root, nil, "rollback", "--plan", plan, "--deployment", "canary")
	if err == nil || interrupted.Plan.Rollout["canary"] != "restoring" {
		t.Fatal("lost rollback intent")
	}
	if err := os.Rename(manifestPath+".saved", manifestPath); err != nil {
		t.Fatal(err)
	}
	if _, err := v3Command(t, root, nil, "resume", "--plan", plan); err == nil {
		t.Fatal("resumed forward during rollback")
	}
	step("rollback", "canary")
	if manifest("canary").Phase != "inactive" || manifest("east").Staged.ID != candidate {
		t.Fatal("rollback crossed target boundary")
	}
	step("resume", "canary")
	done := step("resume", "west")
	if done.Phase != "complete" || done.Authority.Projects["app"].Deployment.Artifact != candidate {
		t.Fatal("lost candidate")
	}
	for _, id := range []string{"east", "west", "canary"} {
		if m := manifest(id); m.Phase != "active" || m.Active.ID != candidate {
			t.Fatal(id, m)
		}
	}
	if _, err := v3Command(t, root, nil, "rollback", "--plan", plan, "--deployment", "east"); err == nil {
		t.Fatal("split a committed project")
	}
	plan = v3OK(t, root, "plan", "--require-external-tls").PlanID
	step("apply", "east")
	if _, err := v3Command(t, root, nil, "resume", "--plan", plan); !errors.Is(err, errManagedExternalVerificationRequired) {
		t.Fatal(err)
	}
	v3OK(t, root, "challenge", "--plan", plan, "--project", "app", "--check", "remote", "--out", filepath.Join(dir, "challenge"))
	restored := step("rollback", "east")
	if len(restored.Plan.Evidence) != 0 || manifest("east").Active.ID != candidate || manifest("west").Phase != "staged" {
		t.Fatal("incorrect evidence or partial rollback")
	}
	v3OK(t, root, "rollback", "--plan", plan)
	for _, id := range []string{"east", "west", "canary"} {
		if m := manifest(id); m.Phase != "active" || m.Active.ID != candidate {
			t.Fatal(id, m)
		}
	}
}

func TestManagedRotationBatch(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	init := v3OK(t, root, "init", "--ecdsa")
	key, err := invokeManaged(t, nil, "verifier-keygen", "--out", filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alpha", "beta"} {
		cfg := managed.Project{Version: 6, ID: id, CA: "dev", FileTarget: id, Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}},
			Checks: []managed.Check{{ID: "remote", Kind: "external_tls", Certificate: "web", Address: "localhost:8443", VerifierKey: key.VerifierKey}}}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	batch := func(mode string) (managedResponse, error) {
		return v3Command(t, root, nil, "renew", "--all", "--independent", "--rotation", mode)
	}
	v3OK(t, root, "renew", "--all", "--independent", "--apply")
	v3OK(t, root, "prepare-ca", "--ecdsa")
	if _, err := batch("--apply"); err == nil {
		t.Fatal("rotation before activation")
	}
	active := v3OK(t, root, "activate-ca")
	if active.Authority.Previous != init.Authority.Current {
		t.Fatal("wrong CA")
	}
	alpha := v3OK(t, root, "apply", "--plan", v3OK(t, root, "plan", "--project", "alpha").PlanID)
	check, err := batch("--check")
	if !errors.Is(err, errProjectNeedsIssuance) || check.Summary.Needed != 1 || check.Summary.Completed != 1 || check.Renewal.Projects[1].Certificates[0].Reason != "signer_changed" {
		t.Fatalf("unexpected assessment: %+v %v", check, err)
	}
	migrated, err := batch("--apply")
	if err != nil || migrated.Renewal.RotationCA != active.Authority.Current || migrated.Authority.Projects["beta"].Deployment.Issuer != active.Authority.Current || migrated.Authority.Projects["alpha"].Revision != alpha.Authority.Projects["alpha"].Revision {
		t.Fatal("incorrect migration", err)
	}
	again, err := batch("--apply")
	if err != nil || again.Authority.Projects["beta"].Revision != migrated.Authority.Projects["beta"].Revision || again.Summary.Completed != 2 {
		t.Fatal("non-idempotent rotation", err)
	}
	v3OK(t, root, "plan", "--operation", "retire")
}
