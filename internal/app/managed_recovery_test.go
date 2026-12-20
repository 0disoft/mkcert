package app

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRecoveryDiffReadOnly(t *testing.T) {
	dir := t.TempDir()
	root, path := filepath.Join(dir, "state"), filepath.Join(dir, "project.json")
	cfg := policyFixture()
	cfg.Rollout = nil
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "init", "--ecdsa")
	v3OK(t, root, "register", "--config", path)
	first := v3OK(t, root, "plan").PlanID
	deployed := v3OK(t, root, "apply", "--plan", first).Plan.Staged
	id := v3OK(t, root, "plan").PlanID
	v3OK(t, root, "apply", "--plan", id, "--deployment", "first")
	before := inspectionFiles(t, dir)
	preview := func(op string, extra ...string) *deploymentDiff {
		return v3OK(t, root, "diff", append([]string{"--plan", id, "--operation", op}, extra...)...).Diff
	}
	rollback := preview("rollback")
	if rollback.Recovery.Previous.Artifact != deployed.Artifact || rollback.Recovery.ArtifactStatus != "available" || rollback.Affected != 1 {
		t.Fatal(rollback.Recovery)
	}
	for _, row := range rollback.Deployments {
		if row.ID == "first" && row.Action != "restore_previous" || row.ID == "second" && row.Action != "unchanged" {
			t.Fatal(row)
		}
	}
	if d := preview("rollback", "--deployment", "first"); d.Recovery.Scope != "deployment" || len(d.Deployments) != 1 {
		t.Fatal(d)
	}
	if d := preview("resume"); d.Recovery.ArtifactStatus != "available" || len(d.Recovery.Blockers) > 0 {
		t.Fatal(d.Recovery)
	}
	table := onboardingCLI(t, true, "diff", "--state", root, "--ca", "dev", "--plan", id, "--operation", "rollback", "--format", "table")
	if !strings.Contains(table, "restore_previous") || !strings.Contains(table, "unchanged") {
		t.Fatal(table)
	}
	if !reflect.DeepEqual(before, inspectionFiles(t, dir)) {
		t.Fatal("preview changed state")
	}
	targeted := preview("resume", "--deployment", "first")
	repeated := v3OK(t, root, "resume", "--plan", id, "--deployment", "first")
	if repeated.TLS != nil || repeated.Phase != "staged" || repeated.Plan.Rollout["first"] != "verified" || repeated.Plan.Rollout["second"] != "pending" {
		t.Fatalf("unexpected targeted resume: %+v", repeated)
	}
	if targeted.Affected != 0 || len(targeted.Deployments) != 1 || targeted.Deployments[0].Action != "unchanged" || targeted.Recovery.ArtifactStatus != "available" {
		t.Fatalf("preview disagrees with targeted resume: %+v", targeted)
	}
	if full := preview("resume"); full.Affected != 2 {
		t.Fatalf("whole-plan resume must include final verification: %+v", full)
	}
	manifest := filepath.Join(root, "authorities", "dev", "deployments", deployed.Artifact, "project.json")
	if err := os.Rename(manifest, manifest+".bak"); err != nil {
		t.Fatal(err)
	}
	before = inspectionFiles(t, dir)
	if d := preview("rollback"); d.Recovery.ArtifactStatus != "unavailable" || len(d.Recovery.Blockers) == 0 {
		t.Fatal(d)
	}
	if !reflect.DeepEqual(before, inspectionFiles(t, dir)) {
		t.Fatal("preview repaired state")
	}
	if err := os.Rename(manifest+".bak", manifest); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "rollback", "--plan", id)
}
