package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/testutil"
)

func TestManagedValidateBeforeRegistration(t *testing.T) {
	fixture := testutil.ReadFile(t, "../../examples/compose-node-readiness/project-v6.json")
	for _, tc := range []struct {
		name, old, replacement string
		flags                  []string
		composeOutput          string
		composeError           error
		composeStatus, reason  string
		field, resourceID      string
	}{
		{name: "manifest only", composeStatus: "not_requested", reason: "ok"},
		{name: "Compose config only", flags: []string{"--compose", "--timeout", "2s"},
			composeOutput: `{"name":"demo","services":{"api":{},"frontend":{}}}`, composeStatus: "verified", reason: "ok"},
		{name: "wrong authority", flags: []string{"--ca", "other"}, composeStatus: "not_requested", reason: "invalid_manifest", field: "ca_id"},
		{name: "wrong schema", old: `"schema_version": 6`, replacement: `"schema_version": 5`,
			flags: []string{"--compose"}, composeStatus: "not_run", reason: "invalid_manifest", field: "schema_version"},
		{name: "unknown kind", old: `"kind": "node"`, replacement: `"kind": "other"`,
			composeStatus: "not_requested", reason: "invalid_manifest", field: "checks.kind", resourceID: "frontend-trust"},
		{name: "invalid Node port", old: `"port": 3000`, replacement: `"port": 0`,
			composeStatus: "not_requested", reason: "invalid_manifest", field: "checks.port", resourceID: "frontend-trust"},
		{name: "missing target service", flags: []string{"--compose"}, composeOutput: `{"name":"demo","services":{"frontend":{}}}`,
			composeStatus: "failed", reason: "unknown_compose_service", field: "targets.service", resourceID: "api"},
		{name: "missing Node service", flags: []string{"--compose"}, composeOutput: `{"name":"demo","services":{"api":{}}}`,
			composeStatus: "failed", reason: "unknown_compose_service", field: "checks.service", resourceID: "frontend-trust"},
		{name: "Compose unavailable", flags: []string{"--compose"}, composeError: errors.New("docker unavailable"),
			composeStatus: "failed", reason: "compose_config_failed", field: "compose_file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := canonicalManagedTestDir(t, t.TempDir())
			configPath := filepath.Join(dir, "project.json")
			composePath := filepath.Join(dir, "compose.yaml")
			config := fixture
			if tc.old != "" {
				config = bytes.Replace(fixture, []byte(tc.old), []byte(tc.replacement), 1)
				if bytes.Equal(fixture, config) {
					t.Fatal("could not mutate example manifest")
				}
			}
			for path, data := range map[string][]byte{configPath: config, composePath: []byte("name: demo\n")} {
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			caroot := filepath.Join(dir, "unused-caroot")
			t.Setenv("CAROOT", caroot)
			wantCompose := tc.composeOutput != "" || tc.composeError != nil
			calls := 0
			run := func(ctx context.Context, cwd string, args ...string) ([]byte, error) {
				calls++
				if !wantCompose || !fileio.SamePath(cwd, dir) || len(args) < 3 || !slices.Equal(args[len(args)-3:], []string{"config", "--format", "json"}) {
					t.Fatalf("unexpected Compose call: %s %v", cwd, args)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("Compose validation has no deadline")
				}
				return []byte(tc.composeOutput), tc.composeError
			}
			report, err := invokeManaged(t, run, append([]string{"validate", "--config", configPath}, tc.flags...)...)
			want := managedValidation{ComposeStatus: tc.composeStatus, Field: tc.field, ResourceID: tc.resourceID}
			if report.Reason != tc.reason || (err == nil) != (tc.reason == "ok") || report.Validation == nil || *report.Validation != want {
				t.Fatalf("unexpected validation report: %+v validation=%+v, %v", report, report.Validation, err)
			}
			if wantCompose != (calls == 1) || calls > 1 || report.State != nil || report.Plan != nil || report.PlanID != "" {
				t.Fatalf("validation changed state or made unexpected calls: %+v, Compose calls=%d", report, calls)
			}
			if err == nil && (report.CA != "dev" || report.Project != "compose-demo" || report.Phase != "complete") {
				t.Fatalf("validation did not report the manifest identity: %+v", report)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 || !bytes.Equal(testutil.ReadFile(t, configPath), config) {
				t.Fatalf("validation touched the workspace: %v, %v", entries, err)
			}
		})
	}
}

func TestManagedValidateFileOnlyAndFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "project.json")
	config := []byte(`{"schema_version":6,"project_id":"simple","ca_id":"dev","certificates":[{"id":"api","names":["localhost"]}]}`)
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	report, err := invokeManaged(t, nil, "validate", "--config", path, "--compose")
	if err != nil || report.Validation == nil || report.Validation.ComposeStatus != "not_configured" {
		t.Fatalf("file-only validation: %+v (%v)", report, err)
	}
	for _, flags := range [][]string{{"--state", "state"}, {"--timeout", "2s"}, {"--compose", "--timeout", "0s"}, {"--ca", ""}} {
		args := append([]string{"validate", "--config", path}, flags...)
		if _, err := parseManagedCommand(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted invalid flags %v", args)
		}
	}
}
