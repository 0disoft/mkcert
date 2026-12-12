package app

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func TestBatchExternalApproval(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	challenges, proofs := filepath.Join(dir, "challenges"), filepath.Join(dir, "proofs")
	cfg := policyFixture()
	cfg.Version = 9
	server := newManagedTLSTestService(t)
	keys := map[string]string{}
	for _, id := range []string{"east", "west", "spare"} {
		key := filepath.Join(dir, id+".key")
		pub, err := generateManagedVerifier(key)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = key
		cfg.Checks = append(cfg.Checks, managed.Check{ID: id, Kind: "external_tls", Deployment: "first", Address: server.address, Certificate: "web", VerifierKey: pub})
	}
	cfg.Approval = &managed.ApprovalPolicy{Groups: []managed.ApprovalGroup{{ID: "pair", Checks: []string{"east", "west", "spare"}, Minimum: 2}}}
	path := filepath.Join(dir, "project.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "init", "--ecdsa")
	v3OK(t, root, "register", "--config", path)
	id := v3OK(t, root, "plan").PlanID
	if _, err := v3Command(t, root, nil, "apply", "--plan", id); !errors.Is(err, errManagedExternalVerificationRequired) {
		t.Fatal(err)
	}
	var manifest managedFileManifest
	base := filepath.Join(dir, "first")
	if err := readCAState(filepath.Join(base, managedFileManifestName), &manifest); err != nil {
		t.Fatal(err)
	}
	pair := manifest.Staged.Certificates["web"]
	if err := server.publish(certificateOutput{file: filepath.Join(base, pair.CertFile), keyFile: filepath.Join(base, pair.KeyFile)}); err != nil {
		t.Fatal(err)
	}
	issue := func(out string) *evidenceSummary {
		return v3OK(t, root, "challenge", "--plan", id, "--outstanding", "--out-dir", out).Batch
	}
	attest := func(key string) *evidenceSummary {
		r, err := invokeManaged(t, nil, "attest", "--key", keys[key], "--challenge-dir", challenges, "--out-dir", proofs)
		if err != nil {
			t.Fatal(err)
		}
		return r.Batch
	}
	if b := issue(challenges); b.Created != 3 {
		t.Fatal(b)
	}
	before := inspectionFiles(t, root)
	if b := issue(challenges); b.Reused != 3 || !reflect.DeepEqual(before, inspectionFiles(t, root)) {
		t.Fatal("rotated outstanding challenges", b)
	}
	if b := attest("east"); b.Created != 1 || b.Skipped != 2 {
		t.Fatal(b)
	}
	if b := attest("east"); b.Reused != 1 {
		t.Fatal(b)
	}
	attest("west")
	west := filepath.Join(proofs, "mkcert-app.west.json")
	data, err := os.ReadFile(west)
	if err != nil {
		t.Fatal(err)
	}
	var proof managedExternalProof
	if err := readCAState(west, &proof); err != nil {
		t.Fatal(err)
	}
	proof.Signature[0] ^= 1
	if err := writeCAState(west, proof); err != nil {
		t.Fatal(err)
	}
	submit := []string{"--plan", id, "--proof-dir", proofs}
	if _, err := v3Command(t, root, nil, "submit", submit...); err == nil || !reflect.DeepEqual(before, inspectionFiles(t, root)) {
		t.Fatal("partial proof commit", err)
	}
	if err := os.WriteFile(west, data, 0600); err != nil {
		t.Fatal(err)
	}
	if b := v3OK(t, root, "submit", submit...).Batch; b.Accepted != 2 || !b.Approvals["app"].Ready {
		t.Fatal(b)
	}
	before = inspectionFiles(t, root)
	if b := v3OK(t, root, "submit", submit...).Batch; b.Accepted != 0 || b.Reused != 2 || !reflect.DeepEqual(before, inspectionFiles(t, root)) {
		t.Fatal("duplicate submission changed state", b)
	}
	if b := issue(filepath.Join(dir, "remaining")); b.Created+b.Reused != 0 {
		t.Fatal("quorum ignored", b)
	}
	recovery := v3OK(t, root, "diff", "--plan", id, "--operation", "rollback").Diff.Recovery
	if !recovery.InvalidatesEvidence || !reflect.DeepEqual(before, inspectionFiles(t, root)) {
		t.Fatal("preview altered proofs", recovery)
	}
	v3OK(t, root, "resume", "--plan", id)
}
