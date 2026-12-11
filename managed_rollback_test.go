package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
)

func TestManagedRollbackRestoresComposeAfterRemovingComposeConfiguration(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	path := filepath.Join(dir, "project.json")
	composeFile := filepath.Join(dir, "compose.yaml")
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
	_, ok := managedTestCLI(t, state, run)
	ok("init", "--ecdsa")
	project := managedProject{Version: 6, ID: "app", CA: "dev", Compose: "compose.yaml",
		Certificates: []managedCertificate{{ID: "web", Names: []string{"localhost", "127.0.0.1"}, ECDSA: true}},
		Targets:      []managedTarget{{ID: "web", Service: "web", Certificate: "web"}},
		Checks:       []managedCheck{{ID: "tls", Kind: "tls", Certificate: "web", Target: "web", Address: runtime.address}},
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
