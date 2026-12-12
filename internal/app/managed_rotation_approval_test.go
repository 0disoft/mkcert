package app

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func TestRotationPausesAtProjectApproval(t *testing.T) {
	root := rotationOutputs(t, "alpha", "beta")
	dir := filepath.Dir(root)
	for _, id := range []string{"alpha", "beta"} {
		plan := v3OK(t, root, "plan", "--project", id)
		v3OK(t, root, "apply", "--plan", plan.PlanID)
	}
	// The project requiring approval sorts between two existing deployments.
	server := newManagedTLSTestService(t)
	key := filepath.Join(dir, "app.key")
	pub, err := generateManagedVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := policyFixture()
	cfg.Version = 9
	cfg.Checks = []managed.Check{{ID: "remote", Kind: "external_tls", Deployment: "first", Address: server.address, Certificate: "web", VerifierKey: pub}}
	cfg.Approval = &managed.ApprovalPolicy{Required: []string{"remote"}}
	path := filepath.Join(dir, "app.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	before := v3OK(t, root, "register", "--config", path).Authority

	wait := func(args ...string) managedResponse {
		t.Helper()
		r, err := v3Command(t, root, nil, "rotate", args...)
		if !errors.Is(err, errManagedExternalVerificationRequired) || r.Phase != "migrating" || r.Project != "app" || r.PlanID == "" || r.Plan == nil || r.Plan.Phase != managedAwaitingExternal || r.Plan.Staged == nil || r.Rotation == nil || r.Rotation.Recovery == nil || r.Rotation.Recovery.Next != "check_external_proofs" {
			t.Fatalf("unexpected rotation pause: %+v %v", r, err)
		}
		a := r.Authority
		if a.Previous != before.Current || a.Current == before.Current || a.Projects["alpha"].Deployment.Issuer != a.Current || !reflect.DeepEqual(a.Projects["beta"], before.Projects["beta"]) {
			t.Fatalf("unexpected migration order: %+v", a)
		}
		if slot := a.Projects["app"]; slot.Pending != r.PlanID || slot.Deployment != nil {
			t.Fatalf("unapproved deployment: %+v", slot)
		}
		return r
	}
	first := wait("--apply", "--ecdsa")
	again := wait("--resume")
	if first.Rotation.ID != again.Rotation.ID || first.PlanID != again.PlanID || !reflect.DeepEqual(first.Plan.Staged, again.Plan.Staged) || !reflect.DeepEqual(first.Authority, again.Authority) {
		t.Fatal("retry changed rotation, staged credentials or project state")
	}

	base := filepath.Join(dir, "first")
	var m managedFileManifest
	if err := readCAState(filepath.Join(base, managedFileManifestName), &m); err != nil {
		t.Fatal(err)
	}
	if m.Phase != "staged" || m.Active != nil || m.Staged == nil || m.Staged.ID != first.Plan.Staged.Artifact {
		t.Fatalf("unexpected staged manifest: %+v", m)
	}
	pair := m.Staged.Certificates["web"]
	if err := server.publish(certificateOutput{file: filepath.Join(base, pair.CertFile), keyFile: filepath.Join(base, pair.KeyFile)}); err != nil {
		t.Fatal(err)
	}
	challenge, proof := filepath.Join(dir, "challenge.json"), filepath.Join(dir, "proof.json")
	v3OK(t, root, "challenge", "--plan", first.PlanID, "--project", "app", "--check", "remote", "--out", challenge)
	if _, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", key, "--out", proof); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "submit", "--plan", first.PlanID, "--proof", proof)
	done := v3OK(t, root, "rotate", "--resume")
	a := done.Authority
	if done.Phase != "awaiting_confirmation" || done.Rotation.ID != first.Rotation.ID || a.Previous != before.Current || a.Current != first.Authority.Current || !reflect.DeepEqual(a.Projects["alpha"], first.Authority.Projects["alpha"]) || a.Projects["beta"].Deployment.Issuer != a.Current {
		t.Fatalf("unexpected post-approval state: %+v", a)
	}
	if app := a.Projects["app"]; app.Pending != "" || app.Last != first.PlanID || !reflect.DeepEqual(app.Deployment, first.Plan.Staged) {
		t.Fatalf("approved candidate not committed: %+v", app)
	}
	for _, dest := range []string{"first", "second"} {
		var active managedFileManifest
		if err := readCAState(filepath.Join(dir, dest, managedFileManifestName), &active); err != nil {
			t.Fatal(err)
		}
		if active.Phase != "active" || active.Staged != nil || !reflect.DeepEqual(active.Active, m.Staged) {
			t.Fatalf("%s published a different candidate: %+v", dest, active)
		}
	}
}
