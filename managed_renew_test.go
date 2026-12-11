package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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
	project := managedProject{Version: 6, ID: "app", CA: "dev", FileTarget: "published"}
	legacy := projectConfig{SchemaVersion: 1}
	now := time.Now().UTC().Truncate(time.Second)
	shortExpiry := now.Add(5 * time.Minute)
	for _, id := range []string{"api", "worker"} {
		names := []string{id + ".localhost"}
		project.Certificates = append(project.Certificates, managedCertificate{ID: id, Names: names, ECDSA: true})
		entry := projectEntry{ID: id, Names: names, CertFile: id + ".pem", KeyFile: id + "-key.pem"}
		legacy.Entries = append(legacy.Entries, entry)
		template, _, err := leafTemplate(names, false)
		if err != nil {
			t.Fatal(err)
		}
		template.NotBefore, template.NotAfter = now.Add(-2*time.Hour), now.Add(7*certificateDay)
		if id == "api" {
			template.NotAfter = shortExpiry
		}
		output := certificateOutput{format: formatPEMPair, file: filepath.Join(dir, entry.CertFile), keyFile: filepath.Join(dir, entry.KeyFile)}
		files, err := signedCertificateFiles(output, template, ca, signer, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := writePEMPair(files, false); err != nil {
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
	authorityBefore := readTestFile(t, authorityPath)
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
	if !reflect.DeepEqual(authorityBefore, readTestFile(t, authorityPath)) {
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
	manifestBefore := readTestFile(t, manifestPath)
	entriesBefore, err := os.ReadDir(plansDir)
	if err != nil || len(entriesBefore) != 1 {
		t.Fatalf("expected only the original renewal plan: %v, %v", entriesBefore, err)
	}
	unchanged := ok("renew", "--apply")
	entriesAfter, err := os.ReadDir(plansDir)
	if err != nil || len(entriesAfter) != len(entriesBefore) || unchanged.PlanID != "" || unchanged.Renewal.Status != "up_to_date" ||
		unchanged.State.Revision != resumed.State.Revision || !reflect.DeepEqual(manifestBefore, readTestFile(t, manifestPath)) {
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
		config := managedProject{Version: 6, ID: id, CA: "dev",
			Certificates: []managedCertificate{{ID: id, Names: []string{"localhost"}, ECDSA: true}},
			Checks:       []managedCheck{{ID: "tls", Kind: "tls", Certificate: id, Address: "localhost:8443"}},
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
	for _, flags := range [][]string{nil, {"--check", "--apply"}} {
		if _, err := parseManagedCommand(slices.Concat(base, flags), io.Discard); err == nil {
			t.Fatalf("renewal accepted ambiguous mode %v", flags)
		}
	}
}
