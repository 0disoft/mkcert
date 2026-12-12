package app

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/testutil"
)

func runProjectCLI(args ...string) ([]byte, error) {
	command, err := parseCommand(args, io.Discard)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = command.run(&out, io.Discard)
	return out.Bytes(), err
}

func TestPlanUsesEnsurePolicyWithoutWriting(t *testing.T) {
	dir, ca := setupIssuance(t)
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	flags := []string{"-json", "-ecdsa", "-days", "7", "-cert-file", cert, "-key-file", key}
	plan := func(name, action, reason, caState string) {
		t.Helper()
		args := append(append([]string{"-plan"}, flags...), name)
		t.Setenv("TRUST_STORES", "invalid")
		raw, err := runProjectCLI(args...)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			SchemaVersion int `json:"schema_version"`
			issuanceResult
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		if result.SchemaVersion != 1 || result.Action != action || result.ReasonCode != reason || result.CAState != caState ||
			result.CertFile != cert || result.KeyFile != key {
			t.Fatalf("unexpected plan: %s", raw)
		}
		if action == "reuse" && (result.CurrentNotAfter == nil || result.RenewalWindowStart == nil ||
			result.NotAfter == nil || !result.NotAfter.Equal(*result.CurrentNotAfter) ||
			!result.RenewalWindowStart.Before(*result.CurrentNotAfter)) {
			t.Fatalf("missing or inconsistent renewal window: %s", raw)
		}
	}
	plan("localhost", "create", "pair_missing", "missing")
	for _, path := range []string{ca, cert, key, filepath.Join(dir, fileio.EnsureLockName)} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("plan changed %q: %v", path, err)
		}
	}
	t.Setenv("TRUST_STORES", "none")
	if _, err := runProjectCLI(append(append([]string{"-ensure"}, flags...), "localhost")...); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(ca, rootKeyName)); err != nil {
		t.Fatal(err)
	}
	before := testutil.ReadFile(t, cert)
	plan("localhost", "reuse", "valid_pair", "present")
	plan("api.localhost", "renew", "san_changed", "present")
	if !bytes.Equal(before, testutil.ReadFile(t, cert)) {
		t.Fatal("planning rewrote the certificate")
	}
	other := &mkcert{CAROOT: filepath.Join(dir, "another-ca"), ecdsa: true}
	if _, err := other.loadSigningCA(true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAROOT", other.CAROOT)
	plan("localhost", "renew", "signer_changed", "present")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	plan("localhost", "renew", "pair_incomplete", "present")
}

func TestProjectPreflightRejectsWholeConfig(t *testing.T) {
	for _, tc := range []struct {
		name, entry, want string
	}{
		{"duplicate id", `{"id":"first","names":["api.test"],"cert_file":"b.pem","key_file":"b-key.pem"}`, "duplicate entry id"},
		{"duplicate path", `{"id":"next","names":["api.test"],"cert_file":"sub/../a-key.pem","key_file":"b-key.pem"}`, "conflicts with"},
		{"case collision", `{"id":"next","names":["api.test"],"cert_file":"A-KEY.pem","key_file":"b-key.pem"}`, "conflicts with"},
		{"Unicode fold", `{"id":"next","names":["api.test"],"cert_file":"a-Key.pem","key_file":"b-key.pem"}`, "conflicts with"},
		{"combined output", `{"id":"next","names":["api.test"],"cert_file":"b.pem","key_file":"b.pem"}`, "conflicts with"},
		{"configuration overwrite", `{"id":"next","names":["api.test"],"cert_file":"project.json","key_file":"b-key.pem"}`, "configuration path"},
		{"escape", `{"id":"next","names":["api.test"],"cert_file":"../b.pem","key_file":"b-key.pem"}`, "inside the project directory"},
		{"bad name", `{"id":"next","names":["invalid domain"],"cert_file":"b.pem","key_file":"b-key.pem"}`, "not a valid hostname"},
		{"missing output directory", `{"id":"next","names":["api.test"],"cert_file":"other/b.pem","key_file":"b-key.pem"}`, "output directory"},
		{"trust option", `{"id":"next","names":["api.test"],"cert_file":"b.pem","key_file":"b-key.pem","install":true}`, "unknown field"},
		{"protected CA", `{"id":"next","names":["api.test"],"cert_file":"ca/rootCA.pem","key_file":"b-key.pem"}`, "would replace a CA file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, ca := setupIssuance(t)
			path := filepath.Join(dir, "project.json")
			config := `{"schema_version":1,"entries":[{"id":"first","names":["localhost"],"cert_file":"a.pem","key_file":"a-key.pem","ecdsa":true},` + tc.entry + `]}`
			if err := os.WriteFile(path, []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := runProjectCLI("-config", path, "-entry", "first"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			for _, path := range []string{ca, filepath.Join(dir, "a.pem"), filepath.Join(dir, fileio.EnsureLockName)} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("failed preflight changed %q: %v", path, err)
				}
			}
		})
	}
}

func TestProjectOutputAliases(t *testing.T) {
	for _, tc := range []struct{ kind, want string }{
		{"hardlink", "conflicts with"},
		{"symlink", "not a regular file"},
		{"directory symlink", "outside the project directory"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir, ca := setupIssuance(t)
			configPath := filepath.Join(dir, "project.json")
			config := projectConfig{SchemaVersion: 1, Entries: []projectEntry{
				{ID: "api", Names: []string{"api.test"}, CertFile: "api.pem", KeyFile: "api-key.pem"},
			}}
			entry := &config.Entries[0]
			switch tc.kind {
			case "directory symlink":
				entry.CertFile = "outside/api.pem"
			case "hardlink", "symlink":
				entry.CertFile = "alias.pem"
			}
			writeTestProject(t, configPath, config)
			var err error
			switch tc.kind {
			case "hardlink":
				err = os.Link(configPath, filepath.Join(dir, entry.CertFile))
			case "symlink":
				err = os.Symlink(configPath, filepath.Join(dir, entry.CertFile))
			case "directory symlink":
				err = os.Symlink(t.TempDir(), filepath.Join(dir, "outside"))
			}
			if err != nil {
				if tc.kind != "hardlink" && runtime.GOOS == "windows" && os.IsPermission(err) {
					t.Skipf("creating links requires Windows developer mode or privilege: %v", err)
				}
				t.Fatal(err)
			}
			for _, mode := range [][]string{nil, {"-plan"}, {"-check"}} {
				flags := append([]string{"-config", configPath}, mode...)
				if _, err := runProjectCLI(flags...); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("mode %v returned %v, want %q", mode, err, tc.want)
				}
			}
			if _, err := os.Stat(ca); !os.IsNotExist(err) {
				t.Fatalf("invalid output changed CAROOT: %v", err)
			}
		})
	}
}

func TestProjectHardlinkCollisionIncludesUnselectedPairs(t *testing.T) {
	dir, _ := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 1, Entries: []projectEntry{
		{ID: "web", Names: []string{"web.test"}, CertFile: "web.pem", KeyFile: "web-key.pem"},
		{ID: "api", Names: []string{"api.test"}, CertFile: "api.pem", KeyFile: "api-key.pem"},
	}}
	writeTestProject(t, path, config)
	if err := os.WriteFile(filepath.Join(dir, "web-key.pem"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "web-key.pem"), filepath.Join(dir, "api.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := runProjectCLI("-check", "-config", path, "-entry", "web"); err == nil ||
		!strings.Contains(err.Error(), "conflicts with entry \"web\" path") {
		t.Fatalf("unselected hardlink collision was missed: %v", err)
	}
}

func TestProjectPlanRevalidatesOutputsWhenReused(t *testing.T) {
	dir, ca := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	outputs := filepath.Join(dir, "outputs")
	if err := os.Mkdir(outputs, 0700); err != nil {
		t.Fatal(err)
	}
	writeTestProject(t, path, projectConfig{SchemaVersion: 1, Entries: []projectEntry{
		{ID: "api", Names: []string{"api.test"}, CertFile: "outputs/api.pem", KeyFile: "outputs/api-key.pem"},
	}})
	m := mkcert{CAROOT: ca, configFile: path}
	plan, policy, err := m.preflightProject(false)
	if err != nil {
		t.Fatal(err)
	}
	session := issuanceSession{root: &m, project: true}
	if results, err := plan.issuanceResults(&session, policy, true); err != nil || results[0].Action != "create" {
		t.Fatalf("initial plan: %+v, %v", results, err)
	}
	previous := filepath.Join(dir, "previous")
	if err := os.Rename(outputs, previous); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(previous, outputs); err != nil {
		if runtime.GOOS == "windows" && os.IsPermission(err) {
			t.Skipf("creating links requires Windows developer mode or privilege: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := plan.issuanceResults(&session, policy, true); err == nil ||
		!strings.Contains(err.Error(), "resolved to a different location after project validation") {
		t.Fatalf("second run accepted a changed output directory: %v", err)
	}
}

func TestLargeProjectCheckKeepsConfigurationOrder(t *testing.T) {
	dir, _ := setupIssuance(t)
	certFile, keyFile := filepath.Join(dir, "sample.pem"), filepath.Join(dir, "sample-key.pem")
	if _, err := runProjectCLI("-ecdsa", "-cert-file", certFile, "-key-file", keyFile, "localhost"); err != nil {
		t.Fatal(err)
	}
	cert, key := testutil.ReadFile(t, certFile), testutil.ReadFile(t, keyFile)
	const count = 72
	config := projectConfig{SchemaVersion: 2, Entries: make([]projectEntry, 0, count)}
	for i := range count {
		id := fmt.Sprintf("entry-%d", count-i)
		entry := projectEntry{ID: id, Names: []string{"localhost"}, CertFile: id + ".pem", KeyFile: id + "-key.pem", ECDSA: true}
		config.Entries = append(config.Entries, entry)
		if i%3 == 0 {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, entry.CertFile), cert, 0600); err != nil {
			t.Fatal(err)
		}
		if i%3 == 2 {
			if err := os.WriteFile(filepath.Join(dir, entry.KeyFile), key, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	path := filepath.Join(dir, "project.json")
	writeTestProject(t, path, config)
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, runErr := runProjectCLI("-check", "-config", path, "-json")
	var report projectResult
	if err := json.Unmarshal(raw, &report); err != nil || !errors.Is(runErr, errProjectNeedsIssuance) || len(report.Entries) != count {
		t.Fatalf("unexpected project check: entries=%d, decode error=%v, run error=%v", len(report.Entries), err, runErr)
	}
	wants := []struct{ action, reason string }{{"create", "pair_missing"}, {"renew", "pair_incomplete"}, {"reuse", "valid_pair"}}
	for i, entry := range report.Entries {
		want := wants[i%len(wants)]
		if entry.ID != config.Entries[i].ID || entry.Action != want.action || entry.ReasonCode != want.reason {
			t.Fatalf("entry %d: %+v, want %q %+v", i, entry, config.Entries[i].ID, want)
		}
	}
	after, err := os.ReadDir(dir)
	if err != nil || len(after) != len(before) {
		t.Fatalf("project check changed directory entries: before=%d, after=%d, err=%v", len(before), len(after), err)
	}
}

func writeTestProject(t *testing.T, path string, config projectConfig) {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestProjectCheckIsReadOnlyAndReportsFailures(t *testing.T) {
	dir, ca := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 1, Entries: []projectEntry{
		{ID: "api", Names: []string{"api.test"}, ECDSA: true, CertFile: "api.pem", KeyFile: "api-key.pem"},
		{ID: "web", Names: []string{"web.test"}, ECDSA: true, CertFile: "web.pem", KeyFile: "web-key.pem"},
	}}
	writeTestProject(t, path, config)
	check := func(want error, actions ...string) projectResult {
		t.Helper()
		raw, err := runProjectCLI("-check", "-config", path, "-json")
		if want != nil && !errors.Is(err, want) || want == nil && err != nil {
			t.Fatalf("check returned %v, want %v: %s", err, want, raw)
		}
		var report projectResult
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		if report.Mode != "check" || report.SchemaVersion != 1 || len(report.Entries) != len(actions) {
			t.Fatalf("unexpected report: %s", raw)
		}
		for i, want := range actions {
			if report.Entries[i].Action != want || report.Entries[i].ID != config.Entries[i].ID {
				t.Fatalf("unexpected report: %s", raw)
			}
		}
		return report
	}
	t.Setenv("TRUST_STORES", "unused-by-check")
	checked := check(errProjectNeedsIssuance, "create", "create")
	raw, err := runProjectCLI("-plan", "-config", path, "-json")
	if err != nil {
		t.Fatal(err)
	}
	var plan projectResult
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	for i, entry := range plan.Entries {
		if entry != checked.Entries[i] {
			t.Fatalf("check and plan disagreed: %+v vs %+v", entry, checked.Entries[i])
		}
	}
	items, err := os.ReadDir(dir)
	if err != nil || len(items) != 1 || items[0].Name() != "project.json" {
		t.Fatalf("check wrote project state: %v (%v)", items, err)
	}
	t.Setenv("TRUST_STORES", "none")
	if _, err := runProjectCLI("-config", path); err != nil {
		t.Fatal(err)
	}
	api := filepath.Join(dir, "api.pem")
	stamp := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(api, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(ca, rootKeyName)); err != nil {
		t.Fatal(err)
	}
	check(nil, "reuse", "reuse")
	config.Entries[0].Names = []string{"changed.test"}
	writeTestProject(t, path, config)
	check(errProjectNeedsIssuance, "renew", "reuse")
	if info, err := os.Stat(api); err != nil || !info.ModTime().Equal(stamp) {
		t.Fatalf("check rewrote %q: %v (%v)", api, info, err)
	}
	if err := os.WriteFile(filepath.Join(ca, rootName), []byte("invalid CA"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err = runProjectCLI("-check", "-config", path, "-json")
	if err == nil || errors.Is(err, errProjectNeedsIssuance) || !bytes.Contains(raw, []byte(`"action": "failed"`)) {
		t.Fatalf("unexpected CA error: %v, %s", err, raw)
	}
}

func TestProjectEntrySelectionOrderAndValidation(t *testing.T) {
	dir, ca := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 1, Entries: []projectEntry{
		{ID: "api", Names: []string{"api.test"}, CertFile: "api.pem", KeyFile: "api-key.pem"},
		{ID: "web", Names: []string{"web.test"}, CertFile: "web.pem", KeyFile: "web-key.pem"},
		{ID: "worker", Names: []string{"worker.test"}, CertFile: "worker.pem", KeyFile: "worker-key.pem"},
	}}
	writeTestProject(t, path, config)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-check"}, "require -config"},
		{[]string{"-entry", "api"}, "require -config"},
		{[]string{"-config", path, "-check", "-plan"}, "mutually exclusive"},
		{[]string{"-config", path, "-entry", "API"}, "unknown project entry id"},
		{[]string{"-config", path, "-entry", "api", "-entry", "api"}, "duplicate selected entry id"},
	} {
		if _, err := runProjectCLI(tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v returned %v, want %q", tc.args, err, tc.want)
		}
	}
	if _, err := os.Stat(ca); !os.IsNotExist(err) {
		t.Fatalf("invalid selections wrote CAROOT: %v", err)
	}
	raw, err := runProjectCLI("-config", path, "-plan", "-json", "-entry", "worker", "-entry", "api")
	if err != nil {
		t.Fatal(err)
	}
	var report projectResult
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Entries) != 2 || report.Entries[0].ID != "api" || report.Entries[1].ID != "worker" {
		t.Fatalf("selected entries are not in configuration order: %s", raw)
	}
}

func TestProjectPlanApplyAndPartialFailure(t *testing.T) {
	dir, ca := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	writeProject := func(firstName string) {
		t.Helper()
		data, err := json.Marshal(projectConfig{SchemaVersion: 1, Entries: []projectEntry{
			{ID: "api", Names: []string{firstName, "127.0.0.1"}, Days: 7, Client: true, ECDSA: true, CertFile: "api.pem", KeyFile: "api-key.pem"},
			{ID: "web", Names: []string{"web.test"}, CertFile: "web.pem", KeyFile: "web-key.pem"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(plan, failed bool, actions ...string) projectResult {
		t.Helper()
		args := []string{"-config", path, "-json"}
		if plan {
			args = append(args, "-plan")
		}
		raw, err := runProjectCLI(args...)
		if (err != nil) != failed {
			t.Fatalf("unexpected CLI error: %v; result %s", err, raw)
		}
		var report projectResult
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		mode := "apply"
		if plan {
			mode = "plan"
		}
		if report.SchemaVersion != 1 || report.Mode != mode || len(report.Entries) != len(actions) {
			t.Fatalf("unexpected report: %s", raw)
		}
		for i, action := range actions {
			if report.Entries[i].Action != action || report.Entries[i].ID != []string{"api", "web"}[i] {
				t.Fatalf("unexpected entry: %s", raw)
			}
		}
		return report
	}
	writeProject("api.test")
	run(true, false, "create", "create")
	if _, err := os.Lstat(ca); !os.IsNotExist(err) {
		t.Fatalf("project plan changed CAROOT: %v", err)
	}
	run(false, false, "create", "create")
	files := []string{"api.pem", "api-key.pem", "web.pem", "web-key.pem"}
	for i, expected := range []struct {
		algorithm x509.PublicKeyAlgorithm
		client    bool
	}{
		{x509.ECDSA, true},
		{x509.RSA, false},
	} {
		certFile, keyFile := filepath.Join(dir, files[2*i]), filepath.Join(dir, files[2*i+1])
		pair, err := readExistingPair([]string{certFile, keyFile})
		if err != nil || pair.leaf == nil {
			t.Fatalf("read issued pair %q: %v (%s)", certFile, err, pair.reason)
		}
		if pair.leaf.PublicKeyAlgorithm != expected.algorithm || slices.Contains(pair.leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) != expected.client {
			t.Fatalf("wrong key algorithm or extended key usage for %q: %v, %v", certFile, pair.leaf.PublicKeyAlgorithm, pair.leaf.ExtKeyUsage)
		}
		lifetime := pair.leaf.NotAfter.Sub(pair.leaf.NotBefore)
		if i == 0 && lifetime != 7*certificate.Day || i == 1 && lifetime <= 7*certificate.Day {
			t.Fatalf("wrong lifetime for %q: %v", certFile, lifetime)
		}
	}
	run(true, false, "reuse", "reuse")
	stamp := time.Unix(1_700_000_000, 0)
	for _, name := range files {
		if err := os.Chtimes(filepath.Join(dir, name), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	run(false, false, "reuse", "reuse")
	for _, name := range files {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !info.ModTime().Equal(stamp) {
			t.Fatalf("reapply rewrote %q (%v, %v)", name, info, err)
		}
	}
	writeProject("updated.test")
	if report := run(true, false, "renew", "reuse"); report.Entries[0].ReasonCode != "san_changed" {
		t.Fatalf("planned renewal lacks a SAN change: %+v", report.Entries[0])
	}
	run(false, false, "renew", "reuse")
	before := testutil.ReadFile(t, filepath.Join(dir, "api.pem"))
	writeProject("unapplied.test")
	keyPath := filepath.Join(ca, rootKeyName)
	signingKey := testutil.ReadFile(t, keyPath)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	report := run(false, true, "failed", "reuse")
	if report.Entries[0].ReasonCode != "signing_unavailable" || report.Entries[0].Error == "" ||
		!bytes.Equal(before, testutil.ReadFile(t, filepath.Join(dir, "api.pem"))) {
		t.Fatalf("failed entry modified the pair or lost the failure: %+v", report.Entries[0])
	}
	if err := os.WriteFile(keyPath, signingKey, 0600); err != nil {
		t.Fatal(err)
	}
	config, err := readProject(path)
	if err != nil {
		t.Fatal(err)
	}
	// Make the unselected pair stale so the test detects accidental execution.
	config.Entries[1].Names = []string{"different.test"}
	writeTestProject(t, path, config)
	for _, name := range files[2:] {
		if err := os.Chtimes(filepath.Join(dir, name), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := runProjectCLI("-config", path, "-entry", report.Entries[0].ID, "-json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Entries) != 1 || report.Entries[0].ID != "api" || report.Entries[0].Action != "renew" {
		t.Fatalf("unexpected targeted retry: %s", raw)
	}
	for _, name := range files[2:] {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !info.ModTime().Equal(stamp) {
			t.Fatalf("targeted retry rewrote %q (%v, %v)", name, info, err)
		}
	}
}
