package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type managedTLSTestService struct {
	address string
	pair    atomic.Pointer[tls.Certificate]
	updates atomic.Int32
}

func newManagedTLSTestService(t *testing.T) *managedTLSTestService {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	service := &managedTLSTestService{address: ln.Addr().String()}
	server := &http.Server{}
	go server.Serve(tls.NewListener(ln, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if pair := service.pair.Load(); pair != nil {
			return pair, nil
		}
		return nil, errors.New("no published certificate")
	}}))
	t.Cleanup(func() { _ = ln.Close(); _ = server.Close() })
	return service
}

func (s *managedTLSTestService) publish(output certificateOutput) error {
	pair, err := tls.LoadX509KeyPair(output.file, output.keyFile)
	if err != nil {
		return err
	}
	s.pair.Store(&pair)
	s.updates.Add(1)
	return nil
}

func TestManagedSelectiveDeploymentAndGroupRecovery(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	projectPath := filepath.Join(dir, "project.json")
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("name: group-test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	host := "localhost"
	project := managedProject{Version: 6, ID: "app", CA: "dev", Compose: "compose.yaml"}
	services := make(map[string]*managedTLSTestService)
	for _, id := range []string{"alpha", "beta", "gamma"} {
		service := newManagedTLSTestService(t)
		services[id] = service
		project.Certificates = append(project.Certificates, managedCertificate{ID: id, Names: []string{host}, ECDSA: true})
		project.Targets = append(project.Targets, managedTarget{ID: id, Service: id, Certificate: id})
		project.Checks = append(project.Checks, managedCheck{ID: id + "-tls", Kind: "tls", Target: id, Certificate: id, ServerName: &host, Address: service.address})
	}
	mode := "initial"
	gammaState := "running"
	driftOnStatus, drifted := false, false
	var baseConfigs, mergedConfigs, starts, commands atomic.Int32
	alphaStarted, betaStarted := make(chan struct{}), make(chan struct{})
	run := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
		commands.Add(1)
		override := struct {
			Services map[string]managedComposeService
		}{Services: map[string]managedComposeService{"alpha": {}, "beta": {}, "gamma": {}}}
		merged := false
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-f" && filepath.Base(args[i+1]) == "compose.json" {
				merged = true
				if err := readCAState(args[i+1], &override); err != nil {
					return nil, err
				}
			}
		}
		if slices.Contains(args, "config") {
			if merged {
				mergedConfigs.Add(1)
			} else {
				baseConfigs.Add(1)
			}
			return json.Marshal(map[string]any{"name": "group-test", "services": override.Services, "drifted": drifted})
		}
		if slices.Contains(args, "ps") {
			drifted = driftOnStatus
			return json.Marshal([]composeContainerStatus{
				{Service: "alpha", State: "running"},
				{Service: "beta", State: "running", Health: "healthy"},
				{Service: "gamma", State: gammaState},
			})
		}
		at := slices.Index(args, "--wait")
		if at < 0 {
			return nil, fmt.Errorf("unexpected Compose command %v", args)
		}
		starts.Add(1)
		for _, id := range args[at+1:] {
			if id == "gamma" {
				gammaState = "running"
			}
			volume := override.Services[id].Volumes[0]
			output := certificateOutput{file: filepath.Join(volume.Source, "tls.crt"), keyFile: filepath.Join(volume.Source, "tls.key")}
			if err := services[id].publish(output); err != nil {
				return nil, err
			}
			if mode == "interrupt-beta" {
				if len(args[at+1:]) != 1 {
					return nil, fmt.Errorf("services are not independent: %v", args)
				}
				started, peer := alphaStarted, betaStarted
				if id == "beta" {
					started, peer = betaStarted, alphaStarted
				}
				close(started)
				select {
				case <-peer:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if id == "beta" {
					return nil, errors.New("Compose lost the reply after updating beta")
				}
			}
		}
		return nil, nil
	}
	call, ok := managedTestCLI(t, state, run)
	writeProject := func() {
		t.Helper()
		if err := writeCAState(projectPath, project); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", projectPath)
	}
	init := ok("init", "--ecdsa")
	writeProject()
	first := ok("plan", "--timeout", "5s")
	baseline := ok("apply", "--plan", first.PlanID).State.Deployment
	store, err := openManagedStore(state, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(store.keyDir(init.State.Current), rootKeyName)
	if err := os.Rename(key, key+".offline"); err != nil {
		t.Fatal(err)
	}
	beforeRenew := commands.Load()
	unchangedRenew := ok("renew", "--apply")
	if unchangedRenew.Renewal.Status != "up_to_date" || unchangedRenew.PlanID != "" ||
		unchangedRenew.State.Deployment.Artifact != baseline.Artifact || commands.Load() != beforeRenew {
		t.Fatalf("up-to-date renewal invoked Compose or created a deployment: %+v", unchangedRenew)
	}
	ca, err := store.certificate(init.State.Current, false)
	if err != nil {
		t.Fatal(err)
	}
	decisionPlan := &managedPlan{Current: init.State.Current, Previous: baseline}
	alpha := readCertificate(t, store.certificateOutput(baseline.Artifact, "alpha").file)
	reuse, err := store.prepareManagedIssuance(decisionPlan, project, ca, alpha.NotBefore.Add(time.Second))
	if err != nil || len(reuse) != 3 || reuse[0].reason != "valid_pair" || !reuse[0].certificate.NotAfter.Equal(alpha.NotAfter) {
		t.Fatalf("expected to keep the pinned leaf's original expiry: %+v, %v", reuse, err)
	}
	renew, err := store.prepareManagedIssuance(decisionPlan, project, ca, alpha.NotAfter.Add(-time.Hour))
	if err != nil || len(renew) != 3 || renew[0].reason != "renewal_due" || !renew[0].certificate.NotAfter.After(alpha.NotAfter) {
		t.Fatalf("expected to decide the renewal and expiry with the signer offline: %+v, %v", renew, err)
	}
	unchanged := ok("plan", "--timeout", "5s")
	baseBefore, mergedBefore, startsBefore := baseConfigs.Load(), mergedConfigs.Load(), starts.Load()
	noOp := ok("apply", "--plan", unchanged.PlanID)
	if !noOp.Plan.Grouped || len(noOp.Plan.Groups) != 0 || services["alpha"].updates.Load() != 1 ||
		noOp.State.Deployment.certificateArtifact("alpha") != baseline.Artifact {
		t.Fatalf("identical deployment changed a mounted generation: %+v", noOp.Plan.Groups)
	}
	if len(noOp.TLS.Results) != 3 || baseConfigs.Load()-baseBefore != 2 || mergedConfigs.Load() != mergedBefore || starts.Load() != startsBefore {
		t.Fatalf("unchanged apply should only check the base twice and verify all live endpoints: %+v", noOp.TLS)
	}

	unchanged = ok("plan", "--timeout", "5s")
	driftOnStatus = true
	finalDrift, err := call("apply", "--plan", unchanged.PlanID)
	if err == nil || !strings.Contains(err.Error(), "resolved Compose configuration changed") || finalDrift.State.Pending != unchanged.PlanID ||
		finalDrift.TLS == nil || len(finalDrift.TLS.Results) != 3 || starts.Load() != startsBefore {
		t.Fatalf("unchanged apply did not check for drift after verifying endpoints: %+v, %v", finalDrift, err)
	}
	driftOnStatus, drifted = false, false
	ok("resume", "--plan", unchanged.PlanID)

	gammaState = "exited"
	recoverPlan := ok("plan", "--timeout", "5s")
	driftOnStatus = true
	if _, err := call("apply", "--plan", recoverPlan.PlanID); err == nil || !strings.Contains(err.Error(), "resolved Compose configuration changed") ||
		starts.Load() != startsBefore {
		t.Fatalf("changed Compose settings did not block service recovery: %v", err)
	}
	driftOnStatus, drifted = false, false
	recovered := ok("resume", "--plan", recoverPlan.PlanID)
	if len(recovered.Plan.Groups) != 1 || !slices.Equal(recovered.Plan.Groups[0].Services, []string{"gamma"}) ||
		gammaState != "running" || services["gamma"].updates.Load() != 2 ||
		services["alpha"].updates.Load() != 1 || services["beta"].updates.Load() != 1 {
		t.Fatalf("stopped service recovery did not stay inside its group: %+v", recovered.Plan.Groups)
	}

	project.Certificates[0].Names = append(project.Certificates[0].Names, "alpha.localhost")
	project.Certificates[1].Names = append(project.Certificates[1].Names, "beta.localhost")
	writeProject()
	change := ok("plan", "--parallel", "2", "--timeout", "5s")
	startsBefore = starts.Load()
	if failed, err := call("apply", "--plan", change.PlanID); err == nil || !strings.Contains(err.Error(), rootKeyName) ||
		failed.Plan.Deployment != nil || starts.Load() != startsBefore {
		t.Fatalf("issuing a different certificate should require the CA key before any service update: %+v, %v", failed.Plan, err)
	}
	if err := os.Rename(key+".offline", key); err != nil {
		t.Fatal(err)
	}
	mode = "interrupt-beta"
	baseBefore, mergedBefore = baseConfigs.Load(), mergedConfigs.Load()
	failed, err := call("resume", "--plan", change.PlanID)
	if err == nil || len(failed.Plan.Groups) != 2 || failed.Plan.Groups[0].Phase != "verified" ||
		failed.Plan.Groups[1].Phase != "failed" || services["gamma"].updates.Load() != 2 {
		t.Fatalf("failure did not preserve the independent update: %+v, %v", failed.Plan.Groups, err)
	}
	if baseConfigs.Load()-baseBefore != 2 || mergedConfigs.Load()-mergedBefore != 1 || starts.Load()-startsBefore != 2 {
		t.Fatalf("independent groups should share one merged config and update separately: base=%d merged=%d up=%d",
			baseConfigs.Load()-baseBefore, mergedConfigs.Load()-mergedBefore, starts.Load()-startsBefore)
	}
	mode = "recover"
	restored := ok("rollback", "--plan", change.PlanID, "--group", failed.Plan.Groups[1].ID)
	if restored.Plan.Groups[1].Phase != "restored" || restored.State.Pending != change.PlanID ||
		fingerprint(services["beta"].pair.Load().Certificate[0]) != baseline.Leaves["beta"] ||
		services["alpha"].updates.Load() != 2 || services["gamma"].updates.Load() != 2 {
		t.Fatalf("group rollback changed another group: %+v", restored.Plan.Groups)
	}
	deployed := ok("resume", "--plan", change.PlanID)
	if deployed.State.Pending != "" || deployed.Plan.Groups[1].Phase != "verified" ||
		services["alpha"].updates.Load() != 2 || services["beta"].updates.Load() != 4 || services["gamma"].updates.Load() != 2 ||
		deployed.State.Deployment.certificateArtifact("gamma") != baseline.Artifact {
		t.Fatalf("resume did not operate only on the restored group: %+v", deployed.Plan.Groups)
	}
}

func TestManagedComposeComponentsUseCertificateAndServiceDependencies(t *testing.T) {
	client := "client"
	p := managedProject{
		Targets: []managedTarget{
			{Service: "api", Certificate: "server"}, {Service: "replica", Certificate: "server"},
			{Service: "client", Certificate: client}, {Service: "frontend", Certificate: "front"},
			{Service: "independent", Certificate: "own"},
		},
		Checks: []managedCheck{
			{Kind: "tls", Certificate: "server", ClientCertificate: &client},
			{Kind: "node", Certificate: "front", Service: "probe"},
		},
	}
	cfg := composeConfiguration{Services: map[string]composeServiceConfig{
		"probe":  {DependsOn: json.RawMessage(`{"worker":{}}`)},
		"worker": {NetworkMode: "service:client"},
	}}
	want := [][]string{{"api", "client", "frontend", "replica"}, {"independent"}}
	if got, ok := managedComposeComponents(p, cfg); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("groups %v, want %v", got, want)
	}
	cfg.Services["probe"] = composeServiceConfig{DependsOn: json.RawMessage("true")}
	if _, ok := managedComposeComponents(p, cfg); ok {
		t.Fatal("unrecognized dependencies did not force a full rollout")
	}
}

func TestManagedSignedExternalRetirementEvidence(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	key, otherKey := filepath.Join(dir, "verifier.key"), filepath.Join(dir, "other.key")
	call, ok := managedTestCLI(t, state, nil)
	old := ok("init", "--ecdsa").State.Current
	keygen := func(path string) managedReport {
		t.Helper()
		r, err := invokeManaged(t, nil, "verifier-keygen", "--out", path)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	verifier := keygen(key)
	keygen(otherKey)
	runtime := newManagedTLSTestService(t)
	host := "localhost"
	project := managedProject{Version: 6, ID: "app", CA: "dev",
		Certificates: []managedCertificate{{ID: "web", Names: []string{host}, ECDSA: true}},
		Checks: []managedCheck{{ID: "ci", Kind: "external_tls", Certificate: "web", Address: runtime.address,
			ServerName: &host, VerifierKey: verifier.VerifierKey}},
	}
	path := filepath.Join(dir, "project.json")
	if err := writeCAState(path, &project); err != nil {
		t.Fatal(err)
	}
	store, err := openManagedStore(state, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	ok("register", "--config", path)
	publish := func(d *managedDeployment) {
		t.Helper()
		if err := runtime.publish(store.certificateOutput(d.Artifact, "web")); err != nil {
			t.Fatal(err)
		}
	}
	deploy := func() *managedDeployment {
		t.Helper()
		plan := ok("plan")
		return ok("apply", "--plan", plan.PlanID).State.Deployment
	}
	publish(deploy())
	ok("prepare-ca", "--ecdsa")
	ok("activate-ca")
	replacement := deploy()
	retire := ok("plan", "--operation", "retire")
	other := ok("plan", "--operation", "retire")
	challenge, proof := filepath.Join(dir, "challenge.json"), filepath.Join(dir, "proof.json")
	otherChallenge := filepath.Join(dir, "challenge-other.json")
	ok("challenge", "--plan", retire.PlanID, "--project", "app", "--check", "ci", "--out", challenge)
	ok("challenge", "--plan", other.PlanID, "--project", "app", "--check", "ci", "--out", otherChallenge)
	attest := func(private, output string) error {
		t.Helper()
		_, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", private, "--out", output)
		return err
	}
	if err := attest(key, proof); err == nil || !strings.Contains(err.Error(), "chain_untrusted") {
		t.Fatalf("attested a server still using its old CA: %v", err)
	}
	publish(replacement)
	if err := attest(otherKey, proof); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unregistered verifier attested the endpoint: %v", err)
	}
	if err := attest(key, proof); err != nil {
		t.Fatal(err)
	}
	if _, err := call("submit", "--plan", other.PlanID, "--proof", proof); err == nil {
		t.Fatal("a different plan accepted the same signed proof")
	}
	blocked, err := call("apply", "--plan", retire.PlanID)
	if err == nil || blocked.State.Previous != old || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("retirement without proof was not blocked: %+v, %v", blocked.State, err)
	}
	var edited managedExternalProof
	if err := readCAState(proof, &edited); err != nil {
		t.Fatal(err)
	}
	edited.Signature[0] ^= 1
	bad := filepath.Join(dir, "bad-proof.json")
	if err := writeCAState(bad, edited); err != nil {
		t.Fatal(err)
	}
	if _, err := call("submit", "--plan", retire.PlanID, "--proof", bad); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("modified signature did not fail validation: %v", err)
	}
	accepted := ok("submit", "--plan", retire.PlanID, "--proof", proof)
	ok("submit", "--plan", retire.PlanID, "--proof", proof)
	second := filepath.Join(dir, "second-proof.json")
	if err := attest(key, second); err != nil {
		t.Fatal(err)
	}
	if _, err := call("submit", "--plan", retire.PlanID, "--proof", second); err == nil || !strings.Contains(err.Error(), "already been used") {
		t.Fatalf("a consumed challenge accepted a new observation: %v", err)
	}
	evidence := accepted.Plan.Evidence["app/ci"]
	if err := validateExternalEvidence(evidence, *accepted.Plan, *accepted.Plan, project.Checks[0],
		*replacement, "dev", evidence.Challenge.Expires.Add(time.Second)); err == nil {
		t.Fatal("accepted an expired proof")
	}
	finished := ok("resume", "--plan", retire.PlanID)
	if finished.State.Previous != "" || !slices.Contains(finished.State.History, old) || finished.Phase != "complete" {
		t.Fatalf("valid external proof did not allow retirement: %+v", finished.State)
	}
}
