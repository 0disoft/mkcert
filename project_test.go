package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	for _, path := range []string{ca, cert, key, filepath.Join(dir, ensureLockName)} {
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
	before := readTestFile(t, cert)
	plan("localhost", "reuse", "valid_pair", "present")
	plan("api.localhost", "renew", "san_changed", "present")
	if !bytes.Equal(before, readTestFile(t, cert)) {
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
			if _, err := runProjectCLI("-config", path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			for _, path := range []string{ca, filepath.Join(dir, "a.pem"), filepath.Join(dir, ensureLockName)} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("failed preflight changed %q: %v", path, err)
				}
			}
		})
	}
}

func TestProjectPlanApplyAndPartialFailure(t *testing.T) {
	dir, ca := setupIssuance(t)
	path := filepath.Join(dir, "project.json")
	writeProject := func(firstName string) {
		t.Helper()
		data, err := json.Marshal(projectConfig{SchemaVersion: 1, Entries: []projectEntry{
			{ID: "api", Names: []string{firstName, "127.0.0.1"}, Days: 7, Client: true, ECDSA: true, CertFile: "api.pem", KeyFile: "api-key.pem"},
			{ID: "web", Names: []string{"web.test"}, ECDSA: true, CertFile: "web.pem", KeyFile: "web-key.pem"},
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
	before := readTestFile(t, filepath.Join(dir, "api.pem"))
	writeProject("unapplied.test")
	if err := os.Remove(filepath.Join(ca, rootKeyName)); err != nil {
		t.Fatal(err)
	}
	report := run(false, true, "failed", "reuse")
	if report.Entries[0].ReasonCode != "signing_unavailable" || report.Entries[0].Error == "" ||
		!bytes.Equal(before, readTestFile(t, filepath.Join(dir, "api.pem"))) {
		t.Fatalf("failed entry modified the pair or lost the failure: %+v", report.Entries[0])
	}
}
