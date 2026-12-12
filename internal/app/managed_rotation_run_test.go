package app

import (
	"errors"
	"filippo.io/mkcert/internal/managed"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRotationPreflightAndGuard(t *testing.T) {
	root, _ := auditFixture(t)
	before := inspectionFiles(t, root)
	r, err := v3Command(t, root, nil, "rotation-plan")
	if !errors.Is(err, errDoctorAttention) || r.RotationPlan.Blocked != 1 || !strings.Contains(r.RotationPlan.Projects[0].Blockers[0], "live check") {
		t.Fatal(err, r.RotationPlan)
	}
	if _, err := v3Command(t, root, nil, "rotate", "--apply"); err == nil {
		t.Fatal("rotated without retirement coverage")
	}
	if !reflect.DeepEqual(before, inspectionFiles(t, root)) {
		t.Fatal("failed preflight wrote state")
	}
	for _, args := range [][]string{{}, {"--resume", "--apply"}, {"--apply", "--confirm-retire", newOperationID()}, {"--resume", "--ecdsa"}} {
		onboardingCLI(t, false, append([]string{"rotate", "--state", root, "--ca", "dev"}, args...)...)
	}
}

func TestRotationWorkflow(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	old := v3OK(t, root, "init", "--ecdsa").Authority.Current
	key := filepath.Join(dir, "verifier.key")
	pub, err := generateManagedVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	servers := map[string]*managedTLSTestService{}
	for _, id := range []string{"alpha", "beta"} {
		servers[id] = newManagedTLSTestService(t)
		project := managed.Project{Version: 6, ID: id, CA: "dev", FileTarget: id,
			Certificates: []managed.Certificate{{ID: "api", Names: []string{"127.0.0.1"}, ECDSA: true}},
			Checks:       []managed.Check{{ID: "remote", Kind: "external_tls", Certificate: "api", VerifierKey: pub, Address: servers[id].address}}}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	v3OK(t, root, "renew", "--all", "--independent", "--apply")
	before := inspectionFiles(t, root)
	pre := v3OK(t, root, "rotation-plan").RotationPlan
	if pre.Ready != 2 || pre.Certificates != 2 || pre.External != 2 || !reflect.DeepEqual(before, inspectionFiles(t, root)) {
		t.Fatal(pre)
	}
	start := v3OK(t, root, "rotate", "--apply", "--ecdsa")
	if start.Phase != "awaiting_confirmation" || start.Authority.Previous != old || start.Authority.Current == old {
		t.Fatal(start)
	}
	before = inspectionFiles(t, root)
	if _, err := v3Command(t, root, nil, "rotate", "--resume", "--confirm-retire", newOperationID()); err == nil {
		t.Fatal("wrong rotation accepted")
	}
	if r := v3OK(t, root, "rotate", "--resume"); r.Phase != "awaiting_confirmation" || !reflect.DeepEqual(before, inspectionFiles(t, root)) {
		t.Fatal("duplicate migration", r)
	}
	for id, server := range servers {
		base := filepath.Join(dir, id)
		var m managedFileManifest
		if err := readCAState(filepath.Join(base, managedFileManifestName), &m); err != nil {
			t.Fatal(err)
		}
		pair := m.Active.Certificates["api"]
		if err := server.publish(certificateOutput{file: filepath.Join(base, pair.CertFile), keyFile: filepath.Join(base, pair.KeyFile)}); err != nil {
			t.Fatal(err)
		}
	}
	waiting, err := v3Command(t, root, nil, "rotate", "--resume", "--confirm-retire", start.Rotation.ID)
	if !errors.Is(err, errManagedExternalVerificationRequired) || waiting.Authority.Previous != old || waiting.PlanID == "" {
		t.Fatal(err, waiting)
	}
	challenges, proofs := filepath.Join(dir, "challenges"), filepath.Join(dir, "proofs")
	v3OK(t, root, "challenge", "--plan", waiting.PlanID, "--outstanding", "--out-dir", challenges)
	if _, err := invokeManaged(t, nil, "attest", "--challenge-dir", challenges, "--key", key, "--out-dir", proofs); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "submit", "--plan", waiting.PlanID, "--proof-dir", proofs)
	manifest := filepath.Join(dir, "alpha", managedFileManifestName)
	if err := os.Rename(manifest, manifest+".backup"); err != nil {
		t.Fatal(err)
	}
	if r, err := v3Command(t, root, nil, "rotate", "--resume"); err == nil || r.Authority.Previous != old {
		t.Fatal("retired with missing output")
	}
	if err := os.Rename(manifest+".backup", manifest); err != nil {
		t.Fatal(err)
	}
	done := v3OK(t, root, "rotate", "--resume")
	if done.Phase != "complete" || done.Authority.Previous != "" || done.Rotation.ID != start.Rotation.ID {
		t.Fatal(done)
	}
	if len(v3OK(t, root, "history").Audit.Plans) != 5 {
		t.Fatal("unexpected extra plans")
	}
	s, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate process exit after authority publication, before both final writes.
	p, err := s.loadPlan(waiting.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	p.Phase = "verified"
	if err := s.savePlan(&p); err != nil {
		t.Fatal(err)
	}
	if err := s.checkpointRotation(done.Rotation, "retiring"); err != nil {
		t.Fatal(err)
	}
	if r := v3OK(t, root, "rotate", "--resume"); r.Phase != "complete" || r.Plan.Phase != "complete" {
		t.Fatal(r)
	}
}
