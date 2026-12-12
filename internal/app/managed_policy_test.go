package app

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func policyFixture() managed.Project {
	return managed.Project{Version: 8, CA: "dev", ID: "app",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"127.0.0.1"}, ECDSA: true}},
		Deployments: []managed.Destination{
			{ID: "second", Kind: "file", Directory: "second", Certificates: []string{"web"}},
			{ID: "first", Kind: "file", Directory: "first", Certificates: []string{"web"}},
		},
		Rollout: &managed.RolloutPolicy{OnFailure: "rollback_stage", Stages: []managed.Stage{
			{ID: "canary", Deployments: []string{"first"}, Observe: "1ms"},
			{ID: "rest", Deployments: []string{"second"}, RequirePreviousHealthy: true},
		}}}
}

func TestPolicyStages(t *testing.T) {
	for _, mode := range []string{"rollback_stage", "rollback_all"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "state")
			cfg := policyFixture()
			cfg.Rollout.OnFailure = mode
			cfg.Deployments = append(cfg.Deployments, managed.Destination{ID: "middle", Kind: "file", Directory: "middle", Certificates: []string{"web"}})
			cfg.Rollout.Stages[1].Deployments = []string{"middle", "second"}
			path := filepath.Join(dir, "app.json")
			if err := writeCAState(path, cfg); err != nil {
				t.Fatal(err)
			}
			v3OK(t, root, "init", "--ecdsa")
			v3OK(t, root, "register", "--config", path)
			id := v3OK(t, root, "plan").PlanID
			if _, err := v3Command(t, root, nil, "apply", "--plan", id, "--deployment", "second"); err == nil {
				t.Fatal("bypassed stage order")
			}
			blocker := filepath.Join(dir, "second", "occupied")
			if err := os.Mkdir(filepath.Dir(blocker), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(blocker, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
			failed, err := v3Command(t, root, nil, "apply", "--plan", id)
			if err == nil || failed.Plan == nil || len(failed.Plan.Stages) != 2 || failed.Plan.Stages[0].Status != "verified" {
				t.Fatalf("stage failure %v %+v", err, failed.Plan)
			}
			if failed.Plan.Rollout["middle"] != "restored" {
				t.Fatal("failed stage left a partial deployment", failed.Plan)
			}
			if mode == "rollback_all" {
				if failed.Phase != "rolled_back" || failed.Authority.Projects["app"].Pending != "" || failed.Plan.Rollout["first"] != "restored" {
					t.Fatalf("full rollback: %v %+v", err, failed.Plan)
				}
				return
			}
			if failed.Plan.Rollout["first"] != "verified" || failed.Plan.Stages[1].Status != "rolled_back" {
				t.Fatal(failed.Plan)
			}
			artifact := failed.Plan.Staged.Artifact
			if err := os.Remove(blocker); err != nil {
				t.Fatal(err)
			}
			done := v3OK(t, root, "resume", "--plan", id)
			if done.Phase != "complete" || done.Authority.Projects["app"].Deployment.Artifact != artifact || len(done.Plan.Stages) != 3 {
				t.Fatal(done.Plan)
			}
			audit := v3OK(t, root, "inspect", "--plan", id).Audit.Plans[0]
			if len(audit.Runs) != 2 || audit.Runs[0].Reason != "deployment_failed" || audit.Certificates[0].Action != "create" || audit.Created == nil {
				t.Fatal(audit)
			}
			v3OK(t, root, "rollback", "--plan", id)
			history := v3OK(t, root, "history", "--project", "app").Audit.Plans
			if len(history) != 1 || history[0].Phase != "rolled_back" || history[0].Runs[2].Reason != "operator_requested" {
				t.Fatal(history)
			}
			v3OK(t, root, "unregister", "--project", "app")
			v3OK(t, root, "prune", "--history", "--apply")
			if _, err := os.Stat(filepath.Join(root, "authorities", "dev", "plans", id+".json.runs")); !os.IsNotExist(err) {
				t.Fatal("orphan audit file", err)
			}
		})
	}
}

func TestPolicyQuorum(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	cfg := policyFixture()
	server := newManagedTLSTestService(t)
	paths := map[string]string{}
	keys := map[string]string{}
	for _, name := range []string{"must", "east", "duplicate", "west", "spare"} {
		path := filepath.Join(dir, name+".key")
		if name == "duplicate" {
			path = paths["east"]
			keys[name] = keys["east"]
		} else {
			verifier, err := invokeManaged(t, nil, "verifier-keygen", "--out", path)
			if err != nil {
				t.Fatal(err)
			}
			keys[name] = verifier.VerifierKey
		}
		paths[name] = path
		cfg.Checks = append(cfg.Checks, managed.Check{ID: name, Deployment: "first", Kind: "external_tls", Certificate: "web", Address: server.address, VerifierKey: keys[name]})
	}
	cfg.Approval = &managed.ApprovalPolicy{Required: []string{"must"}, Groups: []managed.ApprovalGroup{{ID: "remote", Minimum: 2, Checks: []string{"east", "duplicate", "west", "spare"}}}}
	path := filepath.Join(dir, "app.json")
	save := func() {
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
	}
	save()
	v3OK(t, root, "init", "--ecdsa")
	v3OK(t, root, "register", "--config", path)
	if !v3OK(t, root, "diff").Diff.Required {
		t.Fatal("preview lost approval")
	}
	waiting, err := v3Command(t, root, nil, "renew", "--apply")
	if !errors.Is(err, errManagedExternalVerificationRequired) {
		t.Fatal(err)
	}
	id := waiting.PlanID
	var m managedFileManifest
	base := filepath.Join(dir, "first")
	if err := readCAState(filepath.Join(base, managedFileManifestName), &m); err != nil {
		t.Fatal(err)
	}
	pair := m.Staged.Certificates["web"]
	if err := server.publish(certificateOutput{file: filepath.Join(base, pair.CertFile), keyFile: filepath.Join(base, pair.KeyFile)}); err != nil {
		t.Fatal(err)
	}
	prove := func(name string) {
		t.Helper()
		challenge := filepath.Join(dir, name+".json")
		proof := challenge + ".proof"
		v3OK(t, root, "challenge", "--plan", id, "--project", "app", "--check", name, "--out", challenge)
		if _, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", paths[name], "--out", proof); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "submit", "--plan", id, "--proof", proof)
	}
	prove("east")
	prove("duplicate")
	report, err := v3Command(t, root, nil, "doctor", "--all")
	if !errors.Is(err, errDoctorAttention) {
		t.Fatal(err)
	}
	approval := report.Doctor.Projects[0].Approval
	if approval.Groups[0].Valid != 1 || !slices.Contains(approval.Outstanding, "west") {
		t.Fatal(approval)
	}
	prove("west")
	if _, err := v3Command(t, root, nil, "resume", "--plan", id); !errors.Is(err, errManagedExternalVerificationRequired) {
		t.Fatal("missing required check", err)
	}
	prove("must")
	cfg.Approval.Groups[0].Minimum = 1
	save()
	if _, err := v3Command(t, root, nil, "resume", "--plan", id); err == nil {
		t.Fatal("accepted changed policy")
	}
	cfg.Approval.Groups[0].Minimum = 2
	save()
	done := v3OK(t, root, "renew", "--all", "--independent", "--resume-ready")
	if done.Summary.Completed != 1 {
		t.Fatal(done)
	}
	audit := v3OK(t, root, "inspect", "--plan", id).Audit.Plans[0]
	if audit.Approved == nil || len(audit.Quorums) != 1 || audit.Quorums[0].Valid != 2 || len(audit.Evidence) != 4 || audit.Phase != "complete" {
		t.Fatal(audit)
	}
}

func TestPolicyCompose(t *testing.T) {
	dir := canonicalManagedTestDir(t, t.TempDir())
	root := filepath.Join(dir, "state")
	server, run := rollbackComposeFixture(t, filepath.Join(dir, "compose.yaml"))
	cfg := policyFixture()
	cfg.Deployments[0] = managed.Destination{ID: "second", Kind: "compose", File: "compose.yaml", Bindings: []managed.Target{{ID: "proxy", Service: "web", Certificate: "web"}}}
	cfg.Checks = []managed.Check{{ID: "live", Deployment: "second", Kind: "tls", Certificate: "web", Target: "proxy", Address: server.address}}
	path := filepath.Join(dir, "policy.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "init", "--ecdsa")
	v3OK(t, root, "register", "--config", path)
	events := watchOnce(t, root, run, nil, "--apply")
	if len(events) < 2 || server.updates.Load() != 1 {
		t.Fatal(events)
	}
	preview, err := v3Command(t, root, run, "diff", "--deployment", "second")
	if err != nil || preview.Diff.Reuse != 1 || preview.Diff.Deployments[0].Action != "converge" {
		t.Fatal(err, preview.Diff)
	}
	audit := v3OK(t, root, "history").Audit.Plans[0]
	if len(audit.Stages) != 2 || len(audit.Stages[1].Checks) != 1 || audit.Stages[1].Checks[0].Status != "verified" {
		t.Fatal(audit)
	}
}

func TestPolicyValidation(t *testing.T) {
	for _, mutate := range []func(*managed.Project){
		func(p *managed.Project) { p.Version = 7 },
		func(p *managed.Project) { p.Rollout.Stages[0].Observe = "-1s" },
		func(p *managed.Project) { p.Rollout.Stages[0].Deployments = []string{"second"} },
		func(p *managed.Project) { p.Rollout.Stages = p.Rollout.Stages[:1] },
		func(p *managed.Project) { p.Rollout.OnFailure = "ignore" },
		func(p *managed.Project) { p.Approval = &managed.ApprovalPolicy{} },
	} {
		cfg := policyFixture()
		mutate(&cfg)
		if _, err := prepareManagedProject(cfg, filepath.Join(t.TempDir(), "project.json"), "dev"); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
}
