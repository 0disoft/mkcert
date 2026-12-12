package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func TestManagedExternalDeploymentRequiresEveryProofAndCanRollback(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	target := filepath.Join(dir, "published")
	manifestPath := filepath.Join(target, managedFileManifestName)
	var forced atomic.Pointer[tls.Certificate]
	local := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	local.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if pair := forced.Load(); pair != nil {
			return pair, nil
		}
		var m managedFileManifest
		if err := readCAState(manifestPath, &m); err != nil {
			return nil, err
		}
		generation := m.Active
		if m.Phase == "staged" || m.Phase == "reverting" {
			generation = m.Staged
		}
		if generation == nil {
			return nil, fmt.Errorf("no local generation")
		}
		pair := generation.Certificates["web"]
		cert, err := tls.LoadX509KeyPair(filepath.Join(target, pair.CertFile), filepath.Join(target, pair.KeyFile))
		return &cert, err
	}}
	local.StartTLS()
	t.Cleanup(local.Close)
	east, west := newManagedTLSTestService(t), newManagedTLSTestService(t)

	call, ok := managedTestCLI(t, stateDir, nil)
	ok("init", "--ecdsa")
	key := filepath.Join(dir, "verifier.key")
	verifier, err := invokeManaged(t, nil, "verifier-keygen", "--out", key)
	if err != nil {
		t.Fatal(err)
	}
	host := "localhost"
	project := managed.Project{Version: 6, ID: "app", CA: "dev", FileTarget: "published",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{host}, ECDSA: true}},
		Checks: []managed.Check{
			{ID: "local", Kind: "tls", Certificate: "web", Address: local.Listener.Addr().String(), ServerName: &host},
			{ID: "east", Kind: "external_tls", Certificate: "web", Address: east.address, ServerName: &host, VerifierKey: verifier.VerifierKey},
			{ID: "west", Kind: "external_tls", Certificate: "web", Address: west.address, ServerName: &host, VerifierKey: verifier.VerifierKey},
		},
	}
	register := func() {
		t.Helper()
		path := filepath.Join(dir, "project.json")
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
	}
	readManifest := func() managedFileManifest {
		t.Helper()
		var m managedFileManifest
		if err := readCAState(manifestPath, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	stage := func(planID string) managedReport {
		t.Helper()
		waiting, err := call("apply", "--plan", planID)
		if !errors.Is(err, errManagedExternalVerificationRequired) || waiting.Phase != managedAwaitingExternal ||
			waiting.Reason != "external_verification_required" || waiting.State.Pending != planID || waiting.Plan.Deployment == nil {
			t.Fatalf("expected the deployment to wait without becoming active: %+v, %v", waiting, err)
		}
		return waiting
	}
	attest := func(challenge, proof string) error {
		t.Helper()
		_, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", key, "--out", proof)
		return err
	}
	store, err := openManagedStore(stateDir, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	register()
	originalPlan := ok("plan", "--timeout", "3s")
	original := ok("apply", "--plan", originalPlan.PlanID).State.Deployment
	if originalPlan.Plan.Version != 1 {
		t.Fatal("a plain plan no longer uses the compatible schema")
	}
	oldOutput := store.certificateOutput(original.Artifact, "web")
	for _, runtime := range []*managedTLSTestService{east, west} {
		if err := runtime.publish(oldOutput); err != nil {
			t.Fatal(err)
		}
	}
	oldPair, err := tls.LoadX509KeyPair(oldOutput.file, oldOutput.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	project.Certificates[0].Names = append(project.Certificates[0].Names, "v2.localhost")
	register()
	plan := ok("plan", "--require-external-tls", "--timeout", "2s")
	if plan.Plan.Version != 2 {
		t.Fatal("external gate must use the new plan schema")
	}
	eastChallenge, eastProof := filepath.Join(dir, "east.json"), filepath.Join(dir, "east-proof.json")
	if _, err := call("challenge", "--plan", plan.PlanID, "--project", "app", "--check", "east", "--out", eastChallenge); err == nil {
		t.Fatal("issued a challenge before applying the candidate")
	}
	waiting := stage(plan.PlanID)
	d := *waiting.Plan.Deployment
	if m := readManifest(); m.Active.ID != original.Artifact || m.Staged.ID != d.Artifact || m.Phase != "staged" ||
		waiting.State.Deployment.Artifact != original.Artifact || d.Leaves["web"] == original.Leaves["web"] {
		t.Fatalf("candidate was not staged independently of the active generation: %+v", m)
	}
	westChallenge, westProof := filepath.Join(dir, "west.json"), filepath.Join(dir, "west-proof.json")
	ok("challenge", "--plan", plan.PlanID, "--project", "app", "--check", "east", "--out", eastChallenge)
	ok("challenge", "--plan", plan.PlanID, "--project", "app", "--check", "west", "--out", westChallenge)
	if err := attest(eastChallenge, eastProof); err == nil || !strings.Contains(err.Error(), "certificate_mismatch") {
		t.Fatalf("the stale, same-CA leaf was accepted by the external verifier: %v", err)
	}
	if err := east.publish(store.certificateOutput(d.Artifact, "web")); err != nil {
		t.Fatal(err)
	}
	if err := attest(eastChallenge, eastProof); err != nil {
		t.Fatal(err)
	}
	accepted := ok("submit", "--plan", plan.PlanID, "--proof", eastProof)
	evidence := accepted.Plan.Evidence["app/east"]
	if evidence.Challenge.Version != 2 || evidence.Challenge.Operation != "deploy" ||
		evidence.Challenge.Artifact != d.Artifact || evidence.Challenge.Leaf != d.Leaves["web"] {
		t.Fatalf("proof does not bind the current staged deployment: %+v", evidence.Challenge)
	}
	legacy := *accepted.Plan
	legacy.Version, legacy.Kind = 1, "retire"
	if err := validateExternalEvidence(evidence, legacy, legacy, project.Checks[1], d, "dev", evidence.Proof.Observation.At); err == nil {
		t.Fatal("a deployment proof was accepted for retirement")
	}
	other := d
	other.Artifact = newOperationID()
	if err := validateExternalEvidence(evidence, *accepted.Plan, *accepted.Plan, project.Checks[1], other, "dev", evidence.Proof.Observation.At); err == nil {
		t.Fatal("a deployment proof was accepted for another generation")
	}
	if err := validateExternalEvidence(evidence, *accepted.Plan, *accepted.Plan, project.Checks[1], d, "dev", evidence.Challenge.Expires); err == nil {
		t.Fatal("accepted the proof at its expiry time")
	}
	if partial, err := call("resume", "--plan", plan.PlanID); !errors.Is(err, errManagedExternalVerificationRequired) ||
		partial.State.Deployment.Artifact != original.Artifact || !strings.Contains(err.Error(), "app/west") {
		t.Fatalf("one out of two proofs approved the deployment: %+v, %v", partial, err)
	}
	if err := west.publish(store.certificateOutput(d.Artifact, "web")); err != nil {
		t.Fatal(err)
	}
	if err := attest(westChallenge, westProof); err != nil {
		t.Fatal(err)
	}
	acceptedWest := ok("submit", "--plan", plan.PlanID, "--proof", westProof)
	reissuedChallenge, reissuedProof := filepath.Join(dir, "west-reissued.json"), filepath.Join(dir, "west-reissued-proof.json")
	reissued := ok("challenge", "--plan", plan.PlanID, "--project", "app", "--check", "west", "--out", reissuedChallenge)
	oldWest, newWest := acceptedWest.Plan.Evidence["app/west"], reissued.Plan.Evidence["app/west"]
	if oldWest.Proof == nil || newWest.Proof != nil || newWest.Challenge.Nonce == oldWest.Challenge.Nonce ||
		newWest.Challenge.Artifact != d.Artifact {
		t.Fatalf("reissuing the challenge did not replace its accepted proof: %+v", newWest)
	}
	if _, err := call("submit", "--plan", plan.PlanID, "--proof", westProof); err == nil {
		t.Fatal("proof for the superseded challenge was accepted")
	}
	waitingAgain, err := call("resume", "--plan", plan.PlanID)
	if !errors.Is(err, errManagedExternalVerificationRequired) || !strings.Contains(err.Error(), "app/west") ||
		waitingAgain.State == nil || waitingAgain.State.Pending != plan.PlanID || waitingAgain.State.Deployment == nil ||
		waitingAgain.State.Deployment.Artifact != original.Artifact {
		t.Fatalf("deployment did not wait for replacement evidence: %+v, %v", waitingAgain, err)
	}
	if err := attest(reissuedChallenge, reissuedProof); err != nil {
		t.Fatal(err)
	}
	ok("submit", "--plan", plan.PlanID, "--proof", reissuedProof)
	forced.Store(&oldPair)
	regressed, err := call("resume", "--plan", plan.PlanID)
	if err == nil || errors.Is(err, errManagedExternalVerificationRequired) ||
		regressed.Phase != managedAwaitingExternal || regressed.TLS == nil ||
		len(regressed.TLS.Results) != 1 || regressed.TLS.Results[0].ReasonCode != "certificate_mismatch" ||
		regressed.TLS.Results[0].ServerSHA256 != original.Leaves["web"] {
		t.Fatalf("resume approved a regressed local service: %+v, %v", regressed, err)
	}
	forced.Store(nil)
	approved := ok("resume", "--plan", plan.PlanID)
	if m := readManifest(); approved.Phase != "complete" || approved.Plan.ExternalApprovedAt == nil || approved.State.Pending != "" ||
		m.Active.ID != d.Artifact || m.Staged != nil {
		t.Fatalf("fresh evidence did not promote the staged generation: %+v, %+v", approved, m)
	}
	// Recreate an interruption after the file manifest was promoted and
	// before the authority recorded the approved generation.
	savedApproval := *approved.Plan
	savedApproval.Phase = "verified"
	if err := store.savePlan(&savedApproval); err != nil {
		t.Fatal(err)
	}
	if err := store.save(waiting.State); err != nil {
		t.Fatal(err)
	}
	if replay := ok("resume", "--plan", plan.PlanID); replay.Phase != "complete" || replay.State.Deployment.Artifact != d.Artifact {
		t.Fatalf("approval replay did not finish the same deployment: %+v", replay)
	}

	project.Certificates[0].Names = append(project.Certificates[0].Names, "rollback.localhost")
	register()
	nextPlan := ok("plan", "--require-external-tls", "--timeout", "3s")
	stage(nextPlan.PlanID)
	restored := ok("rollback", "--plan", nextPlan.PlanID)
	if m := readManifest(); restored.Phase != "rolled_back" || restored.State.Pending != "" || m.Active.ID != d.Artifact || m.Staged != nil {
		t.Fatalf("rollback did not restore the previously approved generation: %+v, %+v", restored, m)
	}
	if _, err := call("submit", "--plan", nextPlan.PlanID, "--proof", eastProof); err == nil {
		t.Fatal("a rolled-back plan accepted external evidence")
	}
}

func TestManagedExternalDeploymentRechecksComposeWithoutDeployingAgain(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	runtime := newManagedTLSTestService(t)
	composePath := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(composePath, []byte("name: managed-external-test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	starts := 0
	drift := false
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		rendered := struct {
			Services map[string]managedComposeService `json:"services"`
		}{Services: map[string]managedComposeService{"web": {}}}
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-f" && filepath.Base(args[i+1]) == "compose.json" {
				if err := readCAState(args[i+1], &rendered); err != nil {
					return nil, err
				}
			}
		}
		if slices.Contains(args, "config") {
			return json.Marshal(map[string]any{"name": "managed-external-test", "services": rendered.Services, "drift": drift})
		}
		if slices.Contains(args, "up") {
			starts++
			volume := rendered.Services["web"].Volumes[0]
			return nil, runtime.publish(certificateOutput{file: filepath.Join(volume.Source, "tls.crt"), keyFile: filepath.Join(volume.Source, "tls.key")})
		}
		return nil, fmt.Errorf("unexpected Compose command %v", args)
	}
	call, ok := managedTestCLI(t, stateDir, run)
	ok("init", "--ecdsa")
	key := filepath.Join(dir, "verifier.key")
	verifier, err := invokeManaged(t, nil, "verifier-keygen", "--out", key)
	if err != nil {
		t.Fatal(err)
	}
	project := managed.Project{Version: 6, ID: "app", CA: "dev", Compose: filepath.Base(composePath),
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}},
		Targets:      []managed.Target{{ID: "web", Service: "web", Certificate: "web"}},
	}
	host := "localhost"
	project.Checks = append(project.Checks, managed.Check{ID: "local", Kind: "tls", Target: "web", Certificate: "web", Address: runtime.address, ServerName: &host})
	configPath := filepath.Join(dir, "project.json")
	register := func() {
		t.Helper()
		if err := writeCAState(configPath, project); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", configPath)
	}
	register()
	if _, err := call("plan", "--require-external-tls"); err == nil || !strings.Contains(err.Error(), "requires at least one external_tls") {
		t.Fatalf("missing external checks did not reject the opt-in: %v", err)
	}
	project.Checks = append(project.Checks, managed.Check{ID: "remote", Kind: "external_tls", Certificate: "web",
		Address: runtime.address, ServerName: &host, VerifierKey: verifier.VerifierKey})
	register()
	plan := ok("plan", "--require-external-tls", "--timeout", "3s")
	if waiting, err := call("apply", "--plan", plan.PlanID); !errors.Is(err, errManagedExternalVerificationRequired) ||
		waiting.State.Deployment != nil || starts != 1 {
		t.Fatalf("initial Compose rollout did not wait: %+v, %v", waiting, err)
	}
	challenge, proof := filepath.Join(dir, "challenge.json"), filepath.Join(dir, "proof.json")
	ok("challenge", "--plan", plan.PlanID, "--project", "app", "--check", "remote", "--out", challenge)
	if _, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", key, "--out", proof); err != nil {
		t.Fatal(err)
	}
	ok("submit", "--plan", plan.PlanID, "--proof", proof)
	drift = true
	if pending, err := call("resume", "--plan", plan.PlanID); err == nil ||
		!strings.Contains(err.Error(), "resolved Compose configuration changed") || pending.State.Deployment != nil || starts != 1 {
		t.Fatalf("configuration drift did not block approval: %+v, %v", pending, err)
	}
	drift = false
	if approved := ok("resume", "--plan", plan.PlanID); approved.Phase != "complete" || starts != 1 {
		t.Fatalf("approval repeated the Compose rollout: %+v, starts=%d", approved, starts)
	}
}
