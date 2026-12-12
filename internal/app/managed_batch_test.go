package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/mkcert/internal/managed"
)

func TestManagedIndependentApprovals(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	key := filepath.Join(dir, "key")
	verifier, err := invokeManaged(t, nil, "verifier-keygen", "--out", key)
	if err != nil {
		t.Fatal(err)
	}
	service := newManagedTLSTestService(t)
	for _, id := range []string{"beta", "alpha"} {
		cfg := managed.Project{Version: 7, ID: id, CA: "dev",
			Certificates: []managed.Certificate{{ID: "web", Names: []string{"127.0.0.1"}, ECDSA: true}},
			Deployments:  []managed.Destination{{Kind: "file", ID: "local", Directory: id, Certificates: []string{"web"}}},
		}
		for _, check := range []string{"east", "west"} {
			cfg.Checks = append(cfg.Checks, managed.Check{ID: check, Deployment: "local", Kind: "external_tls", Certificate: "web", Address: service.address, VerifierKey: verifier.VerifierKey})
		}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	batch := func(want error, args ...string) managedResponse {
		t.Helper()
		r, err := v3Command(t, root, nil, "renew", append([]string{"--all", "--independent", "--parallel", "2"}, args...)...)
		if !errors.Is(err, want) || r.Summary == nil || len(r.Renewal.Projects) != 2 || r.PlanID != "" || !r.Renewal.Independent {
			t.Fatalf("batch: %+v, %v", r, err)
		}
		return r
	}
	wait := errManagedExternalVerificationRequired
	preview := v3OK(t, root, "diff", "--project", "alpha", "--require-external-tls").Diff
	if !preview.Required || len(preview.ExternalChecks) != 2 {
		t.Fatalf("missing approval scope: %+v", preview)
	}
	initial := batch(wait, "--apply", "--require-external-tls")
	if initial.Summary.Awaiting != 2 {
		t.Fatalf("missing plans: %+v", initial.Renewal)
	}
	past := time.Now().Add(-48 * time.Hour)
	for _, slot := range initial.Authority.Projects {
		path := filepath.Join(root, "authorities", "dev", "plans", slot.Pending+".json")
		if err := os.Chtimes(path, past, past); err != nil {
			t.Fatal(err)
		}
	}
	events := watchOnce(t, root, nil, wait, "--apply", "--all", "--approval-timeout", "24h")
	if len(events) != 4 {
		t.Fatal(events)
	}
	for _, event := range events {
		if event.Event != "approval.overdue" || event.Plan != initial.Authority.Projects[event.Project].Pending {
			t.Fatal(event)
		}
	}
	v3OK(t, root, "prune", "--history", "--apply")
	again := batch(wait, "--apply")
	for i, id := range []string{"alpha", "beta"} {
		row := again.Renewal.Projects[i]
		if row.Project != id || row.PlanID == "" || row.PlanID != initial.Authority.Projects[id].Pending || row.Approval == nil || !slices.Equal(row.Approval.Outstanding, []string{"east", "west"}) {
			t.Fatalf("invalid pending row: %+v", row)
		}
	}
	prove := func(id, check string) {
		t.Helper()
		plan := initial.Authority.Projects[id].Pending
		var m managedFileManifest
		if err := readCAState(filepath.Join(dir, id, managedFileManifestName), &m); err != nil {
			t.Fatal(err)
		}
		pair := m.Staged.Certificates["web"]
		if err := service.publish(certificateOutput{file: filepath.Join(dir, id, pair.CertFile), keyFile: filepath.Join(dir, id, pair.KeyFile)}); err != nil {
			t.Fatal(err)
		}
		challenge := filepath.Join(dir, id+"-"+check)
		proof := challenge + ".proof"
		v3OK(t, root, "challenge", "--plan", plan, "--project", id, "--check", check, "--out", challenge)
		if _, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", key, "--out", proof); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "submit", "--plan", plan, "--proof", proof)
	}
	prove("alpha", "east")
	prove("alpha", "west")
	prove("beta", "west")
	inspection, err := v3Command(t, root, nil, "doctor", "--all")
	if !errors.Is(err, errDoctorAttention) || inspection.Doctor == nil || len(inspection.Doctor.Projects) != 2 {
		t.Fatalf("unexpected doctor result: %+v %v", inspection, err)
	}
	projects := inspection.Doctor.Projects
	if !projects[0].Approval.Ready || projects[0].Issues[0].Next[2] != "resume" || !slices.Equal(projects[1].Approval.Outstanding, []string{"east"}) || projects[1].Issues[0].Next[2] != "challenge" {
		t.Fatalf("wrong recovery actions: %+v", projects)
	}
	checked := batch(wait, "--check")
	if checked.Summary.Ready != 1 || checked.Authority.Projects["alpha"].Deployment != nil || !slices.Equal(checked.Renewal.Projects[1].Approval.Outstanding, []string{"east"}) {
		t.Fatal("wrong approval state")
	}
	partial := batch(wait, "--resume-ready")
	if partial.Status != "partial" || partial.Summary.Completed != 1 || partial.Summary.Awaiting != 1 || partial.Authority.Projects["beta"].Deployment != nil || partial.Authority.Projects["alpha"].Deployment == nil {
		t.Fatalf("partial: %+v", partial)
	}
	prove("beta", "east")
	done := batch(nil, "--resume-ready")
	if done.Summary.Skipped != 1 || done.Summary.Completed != 1 || done.Authority.Projects["beta"].Deployment == nil {
		t.Fatalf("resume: %+v", done)
	}
	if batch(nil, "--resume-ready").Summary.Skipped != 2 || batch(nil, "--apply").Summary.Completed != 2 {
		t.Fatal("retry not idempotent")
	}
	v3OK(t, root, "prepare-ca", "--ecdsa")
	if r, err := v3Command(t, root, nil, "renew", "--all", "--independent", "--apply"); err == nil || r.Reason != "ca_rotation_in_progress" {
		t.Fatal("ignored CA barrier")
	}
}

func TestManagedIndependentFailureIsolation(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	for _, id := range []string{"alpha", "beta", "gamma"} {
		cfg := managed.Project{Version: 6, ID: id, CA: "dev", FileTarget: id, Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	if err := os.Remove(filepath.Join(dir, "alpha.json")); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"--check", "--apply"} {
		r, err := v3Command(t, root, nil, "renew", "--all", "--independent", mode)
		if err == nil || errors.Is(err, errProjectNeedsIssuance) || r.Status != "partial" || r.Summary.Failed != 1 || r.Renewal.Projects[0].Detail == "" {
			t.Fatalf("%s: %+v %v", mode, r, err)
		}
		if mode == "--check" && r.Summary.Needed != 2 || mode == "--apply" && r.Summary.Completed != 2 {
			t.Fatal(r.Summary)
		}
	}

}

func TestManagedIndependentParallelPlans(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	for _, id := range []string{"alpha", "beta"} {
		cfg := managed.Project{Version: 6, ID: id, CA: "dev", Compose: id + ".yaml",
			Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}},
			Checks:       []managed.Check{{ID: "live", Kind: "tls", Target: "web", Certificate: "web", Address: "localhost:8443"}},
			Targets:      []managed.Target{{ID: "web", Service: "web", Certificate: "web"}}}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	// Neither render can finish before both workers have entered Compose.
	var count atomic.Int32
	arrived := make(chan struct{})
	run := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
		if !slices.Contains(args, "config") {
			return nil, fmt.Errorf("unexpected command")
		}
		if count.Add(1) == 2 {
			close(arrived)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return nil, fmt.Errorf("serial render")
		case <-arrived:
			return nil, fmt.Errorf("simulated Compose outage")
		}
	}
	r, err := v3Command(t, root, run, "renew", "--all", "--apply", "--independent", "--parallel", "2")
	if err == nil || r.Summary.Failed != 2 {
		t.Fatal("expected two independent failures")
	}
	for _, row := range r.Renewal.Projects {
		if !strings.Contains(row.Detail, "simulated Compose outage") {
			t.Fatal(row.Detail)
		}
	}
}

func TestManagedIndependentOptions(t *testing.T) {
	for _, args := range [][]string{{"--independent", "--apply"}, {"--all", "--resume-ready"}, {"--all", "--independent", "--apply", "--resume-ready"}, {"--all", "--independent", "--resume-ready", "--timeout", "1s"}} {
		if _, err := parseManagedCommand(append([]string{"renew", "--state", "test", "--ca", "dev"}, args...), &bytes.Buffer{}); err == nil {
			t.Fatal(args)
		}
	}
	call, ok := managedTestCLI(t, t.TempDir(), nil)
	ok("init", "--ecdsa")
	if _, err := call("renew", "--all", "--independent", "--check"); err == nil {
		t.Fatal("legacy authority accepted v3-only batch")
	}
}
