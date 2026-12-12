package app

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func TestManagedRollbackRestoresComposeAfterRemovingComposeConfiguration(t *testing.T) {
	dir := canonicalManagedTestDir(t, t.TempDir())
	state := filepath.Join(dir, "state")
	path := filepath.Join(dir, "project.json")
	composeFile := filepath.Join(dir, "compose.yaml")
	runtime, run := rollbackComposeFixture(t, composeFile)
	verifyRollbackCompose(t, state, path, composeFile, runtime, run)
}

func rollbackComposeFixture(t *testing.T, composeFile string) (*managedTLSTestService, composeCommand) {
	t.Helper()
	runtime := newManagedTLSTestService(t)
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if !slices.Contains(args, composeFile) {
			return nil, fmt.Errorf("unexpected Compose file: %v", args)
		}
		type render struct {
			Name     string                           `json:"name"`
			Services map[string]managedComposeService `json:"services"`
		}
		result := render{Name: "rollback-test", Services: map[string]managedComposeService{"web": {}}}
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-f" && filepath.Base(args[i+1]) == "compose.json" {
				var override render
				if err := readCAState(args[i+1], &override); err != nil {
					return nil, err
				}
				result.Services = override.Services
			}
		}
		if slices.Contains(args, "config") {
			return json.Marshal(result)
		}
		if slices.Contains(args, "ps") {
			return json.Marshal([]composeContainerStatus{{Service: "web", State: "running"}})
		}
		if slices.Contains(args, "up") {
			mounts := result.Services["web"].Volumes
			if len(mounts) != 1 {
				return nil, fmt.Errorf("expected the original managed bind mount")
			}
			source := mounts[0].Source
			return nil, runtime.publish(certificateOutput{file: filepath.Join(source, "tls.crt"), keyFile: filepath.Join(source, "tls.key")})
		}
		return nil, fmt.Errorf("unexpected Compose command: %v", args)
	}
	return runtime, run
}

func verifyRollbackCompose(t *testing.T, state, path, composeFile string, runtime *managedTLSTestService, run composeCommand) {
	t.Helper()
	_, ok := managedTestCLI(t, state, run)
	ok("init", "--ecdsa")
	project := managed.Project{Version: 6, ID: "app", CA: "dev", Compose: "compose.yaml",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost", "127.0.0.1"}, ECDSA: true}},
		Targets:      []managed.Target{{ID: "web", Service: "web", Certificate: "web"}},
		Checks:       []managed.Check{{ID: "tls", Kind: "tls", Certificate: "web", Target: "web", Address: runtime.address}},
	}
	register := func() {
		t.Helper()
		if err := writeCAState(path, project); err != nil {
			t.Fatal(err)
		}
		ok("register", "--config", path)
	}
	register()
	initial := ok("apply", "--plan", ok("plan").PlanID).State.Deployment
	project.Compose, project.Targets, project.Checks = "", nil, nil
	register()
	replacement := ok("apply", "--plan", ok("plan").PlanID)
	if replacement.State.Deployment.ComposeFile != "" || runtime.updates.Load() != 1 {
		t.Fatalf("standalone deployment unexpectedly used Compose: %+v", replacement.State.Deployment)
	}

	restored := ok("rollback", "--plan", replacement.PlanID)
	if restored.Phase != "rolled_back" || restored.State.Pending != "" ||
		restored.State.Deployment.Artifact != initial.Artifact || restored.State.Deployment.ComposeFile != composeFile ||
		restored.TLS == nil || restored.TLS.Status != "verified" || runtime.updates.Load() != 2 {
		t.Fatalf("rollback did not restore and verify the Compose deployment: %+v", restored)
	}
}

func TestManagedRollbackAfterInterruptedFinalPlanWrite(t *testing.T) {
	for _, advance := range []bool{false, true} {
		t.Run(fmt.Sprintf("other_project_committed=%t", advance), func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			_, ok := managedTestCLI(t, state, nil)
			ok("init", "--ecdsa")
			register := func(id string, names ...string) {
				t.Helper()
				config := managed.Project{Version: 6, ID: id, CA: "dev", FileTarget: id + "-files",
					Certificates: []managed.Certificate{{ID: "web", Names: names, ECDSA: true}}}
				path := filepath.Join(dir, id+".json")
				if err := writeCAState(path, config); err != nil {
					t.Fatal(err)
				}
				ok("register", "--config", path)
			}
			register("alpha", "localhost")
			first := ok("apply", "--plan", ok("plan", "--project", "alpha").PlanID)
			register("alpha", "localhost", "changed.localhost")
			register("beta", "localhost")
			second := ok("apply", "--plan", ok("plan", "--project", "alpha").PlanID)
			store, err := openManagedStore(state, "dev", false)
			if err != nil {
				t.Fatal(err)
			}
			// Recreate the persisted state after authority and file manifest
			// publication, with the final plan write still incomplete.
			interrupted := *second.Plan
			interrupted.Phase = "verified"
			if err := store.savePlan(&interrupted); err != nil {
				t.Fatal(err)
			}
			var betaArtifact string
			if advance {
				beta := ok("apply", "--plan", ok("plan", "--project", "beta").PlanID)
				betaArtifact = beta.State.LookupProject("beta").Deployment.Artifact
			}
			protected, err := store.protectedArtifacts(*ok("status").State)
			if err != nil {
				t.Fatal(err)
			}
			prior := first.State.Deployment.Artifact
			restored := ok("rollback", "--plan", second.PlanID)
			if restored.Phase != "rolled_back" || restored.State.Pending != "" ||
				restored.State.LookupProject("alpha").Deployment.Artifact != prior {
				t.Fatalf("rollback did not restore the prior artifact: %+v", restored)
			}
			if protected[prior] != "recoverable_plan" {
				t.Fatalf("prune could remove the prior artifact after an interrupted commit: %v", protected)
			}
			if advance && restored.State.LookupProject("beta").Deployment.Artifact != betaArtifact {
				t.Fatal("rollback changed the other project's active deployment")
			}
			var manifest managedFileManifest
			if err := readCAState(filepath.Join(dir, "alpha-files", managedFileManifestName), &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.Active == nil || manifest.Active.ID != prior || manifest.Staged != nil {
				t.Fatalf("rollback did not restore the active file manifest: %+v", manifest)
			}
		})
	}
}
