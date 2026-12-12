package app

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/consumer"
	"filippo.io/mkcert/internal/managed"
)

func onboardingCLI(t *testing.T, success bool, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	code := Run(append([]string{"managed"}, args...), nil, &out, &stderr, "")
	if (code == 0) != success || strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatalf("%v: exit %d, stderr %s", args, code, stderr.String())
	}
	return out.String()
}

func TestManagedScaffold(t *testing.T) {
	for _, preset := range []string{"file", "mtls", "compose", "multi"} {
		t.Run(preset, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mkcert.json")
			args := []string{"scaffold", "--project", "my-app", "--ca", "dev", "--name", "localhost", "--name", "127.0.0.1", "--preset", preset, "--out", path}
			out := onboardingCLI(t, true, args...)
			onboardingCLI(t, false, args...)
			data, err := os.ReadFile(path)
			if err != nil || string(data) != out {
				t.Fatal("manifest changed", err)
			}
			var p managed.Project
			if err := json.Unmarshal(data, &p); err != nil || len(p.Certificates) == 0 || len(p.Certificates[0].Names) != 2 || (p.Version == 7) != (preset == "multi") {
				t.Fatal(p, err)
			}
			onboardingCLI(t, true, "validate", "--config", path)
		})
	}
}

func isolateManagedContext(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"APPDATA", "HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(key, dir)
	}
}

func TestManagedSavedContext(t *testing.T) {
	isolateManagedContext(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	v3OK(t, state, "init", "--ecdsa")
	saved := onboardingCLI(t, true, "context", "set", "--state", state, "--ca", "dev", "--project", "app")
	if saved != onboardingCLI(t, true, "context", "show") {
		t.Fatal("context changed")
	}
	for _, test := range []struct {
		args    []string
		project string
	}{
		{[]string{"diff"}, "app"},
		{[]string{"status", "--project", "other"}, "other"},
		{[]string{"doctor", "--all"}, ""},
		{[]string{"plan", "--operation", "retire"}, ""},
		{[]string{"renew", "--check"}, "app"},
		{[]string{"status", "--ca", "other"}, ""},
	} {
		c, err := parseManagedCommand(test.args, io.Discard)
		if err != nil || c.project != test.project || !c.usedContext {
			t.Fatal(test, c, err)
		}
	}
	onboardingCLI(t, false, "status", "--no-context")
	onboardingCLI(t, false, "unregister")
	onboardingCLI(t, true, "status", "--project=")
	path, err := contextPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	onboardingCLI(t, false, "status")
	v3OK(t, state, "status")
	onboardingCLI(t, true, "context", "clear")
	onboardingCLI(t, false, "status")
	v3OK(t, state, "status")
}

func TestManagedResolveRollout(t *testing.T) {
	dir := t.TempDir()
	state, path, target := filepath.Join(dir, "state"), filepath.Join(dir, "project.json"), filepath.Join(dir, "local-tls")
	onboardingCLI(t, true, "scaffold", "--preset", "multi", "--project", "app", "--ca", "dev", "--out", path)
	v3OK(t, state, "init", "--ecdsa")
	v3OK(t, state, "register", "--config", path)
	plan := v3OK(t, state, "plan", "--project", "app")
	v3OK(t, state, "apply", "--plan", plan.PlanID, "--deployment", "local")
	args := []string{"resolve", "--directory", target, "--certificate", "api", "--format", "json"}
	resolve := func(phase string) consumer.Result {
		var r consumer.Result
		if err := json.Unmarshal([]byte(onboardingCLI(t, true, args...)), &r); err != nil || r.Phase != phase {
			t.Fatal(r, err)
		}
		return r
	}
	staged := resolve("staged")
	if staged.ID == "" || len(staged.Leaf) != 64 || !filepath.IsAbs(staged.CertFile) || !filepath.IsAbs(staged.CAFile) || !filepath.IsAbs(staged.KeyFile) {
		t.Fatal(staged)
	}
	v3OK(t, state, "rollback", "--plan", plan.PlanID, "--deployment", "local")
	if r := resolve("inactive"); r.ID != "" || r.KeyFile != "" {
		t.Fatal(r)
	}
	v3OK(t, state, "resume", "--plan", plan.PlanID)
	active := resolve("active")
	if active.ID != staged.ID {
		t.Fatal(active)
	}
	if err := os.WriteFile(active.KeyFile, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	onboardingCLI(t, false, args...)
}
