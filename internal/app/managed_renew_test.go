package app

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/testutil"
)

func TestManagedRenewalReusesPendingFileDeployment(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	call, ok := managedTestCLI(t, stateDir, nil)
	init := ok("init", "--ecdsa")
	store, err := openManagedStore(stateDir, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := store.deploymentCA(init.State.Current)
	if err != nil {
		t.Fatal(err)
	}
	keyDir := store.keyDir(init.State.Current)
	signer, err := (&mkcert{CAROOT: keyDir, caCert: ca}).loadCAKey()
	if err != nil {
		t.Fatal(err)
	}
	project := managed.Project{Version: 6, ID: "app", CA: "dev", FileTarget: "published"}
	legacy := projectConfig{SchemaVersion: 1}
	now := time.Now().UTC().Truncate(time.Second)
	shortExpiry := now.Add(5 * time.Minute)
	for _, id := range []string{"api", "worker"} {
		names := []string{id + ".localhost"}
		project.Certificates = append(project.Certificates, managed.Certificate{ID: id, Names: names, ECDSA: true})
		entry := projectEntry{ID: id, Names: names, CertFile: id + ".pem", KeyFile: id + "-key.pem"}
		legacy.Entries = append(legacy.Entries, entry)
		template, _, err := leafTemplate(names, false)
		if err != nil {
			t.Fatal(err)
		}
		template.NotBefore, template.NotAfter = now.Add(-2*time.Hour), now.Add(7*certificate.Day)
		if id == "api" {
			template.NotAfter = shortExpiry
		}
		output := certificateOutput{format: formatPEMPair, file: filepath.Join(dir, entry.CertFile), keyFile: filepath.Join(dir, entry.KeyFile)}
		files, err := signedCertificateFiles(output, template, ca, signer, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := fileio.WritePEMPair(files, false); err != nil {
			t.Fatal(err)
		}
	}
	projectPath, legacyPath := filepath.Join(dir, "project.json"), filepath.Join(dir, "legacy.json")
	if err := writeCAState(projectPath, project); err != nil {
		t.Fatal(err)
	}
	writeTestProject(t, legacyPath, legacy)
	registered := ok("register", "--config", projectPath, "--legacy", legacyPath)
	before := registered.State.Deployment
	authorityPath := filepath.Join(store.dir, "authority.json")
	authorityBefore := testutil.ReadFile(t, authorityPath)
	plansDir := filepath.Dir(store.planPath(strings.Repeat("0", 32)))
	target := filepath.Join(dir, project.FileTarget)
	keyPath := filepath.Join(keyDir, rootKeyName)
	if err := os.Rename(keyPath, keyPath+".offline"); err != nil {
		t.Fatal(err)
	}
	checked, err := call("renew", "--check")
	if !errors.Is(err, errProjectNeedsIssuance) || checked.Phase != "complete" || checked.Reason != "renewal_needed" ||
		checked.PlanID != "" || checked.Renewal == nil || checked.Renewal.Mode != "check" || len(checked.Renewal.Certificates) != 2 {
		t.Fatalf("expected a read-only renewal decision: %+v, %v", checked, err)
	}
	api, worker := checked.Renewal.Certificates[0], checked.Renewal.Certificates[1]
	if api.ID != "api" || api.Action != "renew" || api.Reason != "renewal_due" || api.CurrentNotAfter == nil ||
		!api.CurrentNotAfter.Equal(shortExpiry) || api.RenewalWindowStart == nil || api.RenewalWindowStart.After(now) ||
		!api.NotAfter.After(shortExpiry) || worker.ID != "worker" || worker.Action != "reuse" ||
		worker.CurrentNotAfter == nil || !worker.NotAfter.Equal(*worker.CurrentNotAfter) {
		t.Fatalf("incorrect renewal decisions: %+v", checked.Renewal.Certificates)
	}
	if !reflect.DeepEqual(authorityBefore, testutil.ReadFile(t, authorityPath)) {
		t.Fatal("renewal check changed authority state")
	}
	for _, path := range []string{plansDir, target} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("renewal check created %q: %v", path, err)
		}
	}
	pending, err := call("renew", "--apply")
	if err == nil || pending.PlanID == "" || pending.State.Pending != pending.PlanID || pending.Phase != "planned" {
		t.Fatalf("expected issuance to wait on the unavailable private key: %+v, %v", pending, err)
	}
	for _, mode := range []string{"--check", "--apply"} {
		blocked, err := call("renew", mode)
		if err == nil || blocked.PlanID != pending.PlanID || blocked.Renewal.Status != "blocked" || blocked.Reason != "pending_plan" {
			t.Fatalf("%s did not return the existing pending plan: %+v, %v", mode, blocked, err)
		}
	}
	if err := os.Rename(keyPath+".offline", keyPath); err != nil {
		t.Fatal(err)
	}
	resumed := ok("resume", "--plan", pending.PlanID)
	after := resumed.State.Deployment
	if resumed.Phase != "complete" || resumed.PlanID != pending.PlanID || after.Leaves["api"] == before.Leaves["api"] ||
		after.Leaves["worker"] != before.Leaves["worker"] {
		t.Fatalf("resume did not replace only the due certificate: %+v", resumed)
	}
	manifestPath := filepath.Join(target, managedFileManifestName)
	var manifest managedFileManifest
	if err := readCAState(manifestPath, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Active == nil || manifest.Active.ID != after.Artifact || manifest.Staged != nil ||
		manifest.Active.Certificates["api"].Leaf != after.Leaves["api"] {
		t.Fatalf("renewal did not publish the verified file deployment: %+v", manifest)
	}
	manifestBefore := testutil.ReadFile(t, manifestPath)
	entriesBefore, err := os.ReadDir(plansDir)
	if err != nil || len(entriesBefore) != 1 {
		t.Fatalf("expected only the original renewal plan: %v, %v", entriesBefore, err)
	}
	unchanged := ok("renew", "--apply")
	entriesAfter, err := os.ReadDir(plansDir)
	if err != nil || len(entriesAfter) != len(entriesBefore) || unchanged.PlanID != "" || unchanged.Renewal.Status != "up_to_date" ||
		unchanged.State.Revision != resumed.State.Revision || !reflect.DeepEqual(manifestBefore, testutil.ReadFile(t, manifestPath)) {
		t.Fatalf("up-to-date file project changed state or created a plan: %+v, %v", unchanged, err)
	}
	project.Certificates[1].Days = 1
	if err := writeCAState(projectPath, project); err != nil {
		t.Fatal(err)
	}
	ok("register", "--config", projectPath)
	applied := ok("renew", "--apply")
	current := applied.State.Deployment
	if applied.Phase != "complete" || applied.PlanID == "" || applied.PlanID == pending.PlanID || applied.Renewal.Status != "applied" ||
		applied.Renewal.Certificates[1].Reason != "lifetime_changed" || current.Leaves["api"] != after.Leaves["api"] ||
		current.Leaves["worker"] == after.Leaves["worker"] {
		t.Fatalf("renew --apply did not issue and deploy exactly the changed certificate: %+v", applied)
	}
}

func TestManagedRenewalSelectsProjectAndBlocksDuringRotation(t *testing.T) {
	dir := t.TempDir()
	call, ok := managedTestCLI(t, filepath.Join(dir, "state"), nil)
	ok("init", "--ecdsa")
	for _, id := range []string{"alpha", "beta"} {
		config := managed.Project{Version: 6, ID: id, CA: "dev",
			Certificates: []managed.Certificate{{ID: id, Names: []string{"localhost"}, ECDSA: true}},
			Checks:       []managed.Check{{ID: "tls", Kind: "tls", Certificate: id, Address: "localhost:8443"}},
		}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, config); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
	}
	if _, err := call("renew", "--check"); err == nil || !strings.Contains(err.Error(), "--project ID") {
		t.Fatalf("renewal did not require selection in a shared CA: %v", err)
	}
	checked, err := call("renew", "--check", "--project", "beta")
	if !errors.Is(err, errProjectNeedsIssuance) || checked.Project != "beta" || len(checked.Renewal.Certificates) != 1 ||
		checked.Renewal.Certificates[0].ID != "beta" || checked.Renewal.Certificates[0].Action != "create" {
		t.Fatalf("renewal did not select the requested undeployed project: %+v, %v", checked, err)
	}
	rotation := ok("prepare-ca", "--ecdsa").State.Next
	for _, phase := range []string{"prepared", "activated"} {
		if phase == "activated" {
			ok("activate-ca")
		}
		for _, mode := range []string{"--check", "--apply"} {
			blocked, err := call("renew", mode, "--project", "beta")
			if err == nil || blocked.PlanID != "" || blocked.Reason != "ca_rotation_in_progress" ||
				blocked.Renewal.Status != "blocked" || blocked.Renewal.RotationCA != rotation {
				t.Fatalf("%s %s did not identify the current rotation: %+v, %v", phase, mode, blocked, err)
			}
		}
	}
}

func TestManagedRenewalRequiresExplicitMode(t *testing.T) {
	base := []string{"renew", "--state", "state", "--ca", "dev"}
	for _, flags := range [][]string{
		nil, {"--check", "--apply"}, {"--check", "--all", "--project", "alpha"}, {"--check", "--require-external-tls"},
	} {
		if _, err := parseManagedCommand(slices.Concat(base, flags), io.Discard); err == nil {
			t.Fatalf("renewal accepted ambiguous mode %v", flags)
		}
	}
}

func TestManagedRenewAllChecksAndAppliesSequentially(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	call, ok := managedTestCLI(t, state, nil)
	ok("init", "--ecdsa")
	path := func(id string) string { return filepath.Join(dir, id+".json") }
	config := func(id, name string) {
		t.Helper()
		project := managed.Project{Version: 6, ID: id, CA: "dev", FileTarget: id + "-files",
			Certificates: []managed.Certificate{{ID: "web", Names: []string{name}, ECDSA: true}}}
		if err := writeCAState(path(id), project); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"gamma", "beta", "alpha"} {
		config(id, "localhost")
		ok("register", "--config", path(id))
	}
	store, err := openManagedStore(state, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	authority := filepath.Join(store.dir, "authority.json")
	before := testutil.ReadFile(t, authority)
	checked, err := call("renew", "--all", "--check", "--parallel", "2")
	if !errors.Is(err, errProjectNeedsIssuance) || checked.Renewal.Status != "renewal_needed" || checked.PlanID != "" {
		t.Fatalf("checks did not report required issuance: %+v, %v", checked, err)
	}
	for i, id := range []string{"alpha", "beta", "gamma"} {
		if len(checked.Renewal.Projects) != 3 {
			t.Fatalf("expected exactly three ordered check results: %+v", checked.Renewal)
		}
		row := checked.Renewal.Projects[i]
		if row.Project != id || row.Status != "renewal_needed" || len(row.Certificates) != 1 || row.Certificates[0].Action != "create" {
			t.Fatalf("incorrect check result for %s: %+v", id, row)
		}
	}
	config("gamma", "unregistered.localhost")
	checked, err = call("renew", "--all", "--check")
	if err == nil || errors.Is(err, errProjectNeedsIssuance) || checked.Renewal.Projects[2].Status != "failed" ||
		checked.Renewal.Projects[0].Status != "renewal_needed" || !bytes.Equal(before, testutil.ReadFile(t, authority)) {
		t.Fatalf("failed assessment hid other decisions or changed state: %+v, %v", checked, err)
	}
	for _, path := range []string{filepath.Join(store.dir, "plans"), filepath.Join(dir, "alpha-files")} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("check wrote %s: %v", path, err)
		}
	}

	part, err := call("renew", "--all", "--apply")
	rows := part.Renewal.Projects
	if err == nil || rows[0].Status != "applied" || rows[1].Status != "applied" || rows[2].Status != "failed" ||
		part.State.Revision != checked.State.Revision+2 || part.State.Pending != "" || part.State.LookupProject("gamma").Deployment != nil {
		t.Fatalf("expected two committed renewals before the failure: %+v, %v", part, err)
	}
	for i, row := range rows[:2] {
		p, err := store.loadPlan(row.PlanID)
		if err != nil || p.Revision != checked.State.Revision+uint64(i) || p.Phase != "complete" {
			t.Fatalf("plan for %s did not use the latest authority revision: %+v, %v", row.Project, p, err)
		}
	}
	config("gamma", "localhost")
	done := ok("renew", "--all", "--apply")
	rows = done.Renewal.Projects
	if rows[0].Status != "up_to_date" || rows[0].PlanID != "" || rows[1].Status != "up_to_date" ||
		rows[1].PlanID != "" || rows[2].Status != "applied" || done.State.Revision != part.State.Revision+1 {
		t.Fatalf("retry replaced already completed work: %+v", done)
	}
	allCurrent := ok("renew", "--all", "--check")
	if allCurrent.State.Revision != done.State.Revision || allCurrent.Renewal.Status != "complete" {
		t.Fatalf("all projects should now be current: %+v", allCurrent)
	}
}

func TestManagedRenewAllStopsForExternalEvidence(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	call, ok := managedTestCLI(t, state, nil)
	ok("init", "--ecdsa")
	runtime := newManagedTLSTestService(t)
	key := filepath.Join(dir, "verifier.key")
	verifier, err := invokeManaged(t, nil, "verifier-keygen", "--out", key)
	if err != nil {
		t.Fatal(err)
	}
	host := "localhost"
	for _, id := range []string{"beta", "alpha"} {
		project := managed.Project{Version: 6, ID: id, CA: "dev", FileTarget: id + "-files",
			Certificates: []managed.Certificate{{ID: "web", Names: []string{host}, ECDSA: true}},
			Checks: []managed.Check{{ID: "remote", Kind: "external_tls", Certificate: "web", Address: runtime.address,
				ServerName: &host, VerifierKey: verifier.VerifierKey}}}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
	}
	wait, err := call("renew", "--all", "--apply", "--require-external-tls")
	if !errors.Is(err, errManagedExternalVerificationRequired) || wait.Renewal.Status != managedAwaitingExternal ||
		wait.Project != "alpha" || wait.PlanID == "" || wait.State.Pending != wait.PlanID ||
		wait.Renewal.Projects[0].PlanID != wait.PlanID || wait.Renewal.Projects[1].Status != "not_run" {
		t.Fatalf("batch crossed the external approval boundary: %+v, %v", wait, err)
	}
	blocked, err := call("renew", "--all", "--check")
	if !errors.Is(err, errManagedExternalVerificationRequired) || blocked.PlanID != wait.PlanID ||
		blocked.Renewal.Projects[0].Status != managedAwaitingExternal || blocked.Renewal.Projects[1].Status != "not_run" {
		t.Fatalf("retry did not report the existing approval boundary: %+v, %v", blocked, err)
	}
	store, err := openManagedStore(state, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.publish(store.certificateOutput(wait.Plan.Deployment.Artifact, "web")); err != nil {
		t.Fatal(err)
	}
	challenge, proof := filepath.Join(dir, "challenge.json"), filepath.Join(dir, "proof.json")
	ok("challenge", "--plan", wait.PlanID, "--project", "alpha", "--check", "remote", "--out", challenge)
	if _, err := invokeManaged(t, nil, "attest", "--challenge", challenge, "--key", key, "--out", proof); err != nil {
		t.Fatal(err)
	}
	ok("submit", "--plan", wait.PlanID, "--proof", proof)
	done := ok("resume", "--plan", wait.PlanID)
	wait, err = call("renew", "--all", "--apply", "--require-external-tls")
	if !errors.Is(err, errManagedExternalVerificationRequired) || wait.Project != "beta" ||
		wait.Renewal.Projects[0].Status != "up_to_date" || wait.Renewal.Projects[1].Status != managedAwaitingExternal ||
		wait.Plan.Revision != done.State.Revision {
		t.Fatalf("batch failed to continue from the approved deployment: %+v, %v", wait, err)
	}
	reverted := ok("rollback", "--plan", wait.PlanID)
	if reverted.State.Pending != "" || reverted.State.LookupProject("alpha").Deployment.Artifact != done.State.LookupProject("alpha").Deployment.Artifact ||
		reverted.State.LookupProject("beta").Deployment != nil {
		t.Fatalf("rolling back the waiting project affected a completed project: %+v", reverted)
	}
}
