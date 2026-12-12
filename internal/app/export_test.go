package app

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/testutil"
	"filippo.io/mkcert/internal/truststore"
)

func rotationTestState(t *testing.T, oldDir, oldSHA, nextDir, nextSHA string) rotationState {
	t.Helper()
	old, err := fileio.ResolvedPath(oldDir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := fileio.ResolvedPath(nextDir)
	if err != nil {
		t.Fatal(err)
	}
	return rotationState{
		Version: 1, Phase: "prepared", OldDir: old, OldSHA256: oldSHA, NextDir: next, NextSHA: nextSHA,
		Stores: []string{"system"}, Verified: []truststore.Location{{Store: "system", Path: "fixture"}},
	}
}

func TestExportCAOverlapPhasesAndFingerprints(t *testing.T) {
	old, oldFile := newTestPublicCA(t)
	next, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, filepath.Dir(oldFile), certificate.Fingerprint(old.Raw), filepath.Dir(nextFile), certificate.Fingerprint(next.Raw))
	t.Setenv("CAROOT", state.OldDir)
	t.Setenv("TRUST_STORES", "unused-by-export")
	for _, path := range []string{state.OldDir, state.NextDir} {
		if err := os.Remove(filepath.Join(path, rootKeyName)); err != nil {
			t.Fatal(err)
		}
	}
	export := func(phase string, want ...string) {
		t.Helper()
		raw, err := runProjectCLI("-export-ca", "-overlap", "-json")
		if err != nil {
			t.Fatal(err)
		}
		var report caExportReport
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		if report.SchemaVersion != 1 || report.Phase != phase || len(report.Certificates) != len(want) || report.CertFile != "" {
			t.Fatalf("unexpected export: %s", raw)
		}
		assertPublicBundle(t, []byte(report.PEM), want...)
		for i, sha := range want {
			if entry := report.Certificates[i]; entry.SHA256 != sha || entry.Active != (i == 0) {
				t.Fatalf("unexpected CA metadata: %+v", entry)
			}
		}
	}
	export("idle", state.OldSHA256)
	for _, tc := range []struct {
		phase string
		want  []string
	}{
		{"preparing", []string{state.OldSHA256}},
		{"prepared", []string{state.OldSHA256, state.NextSHA}},
		{"active", []string{state.NextSHA, state.OldSHA256}},
		{"retiring", []string{state.NextSHA}},
		{"retired", []string{state.NextSHA}},
	} {
		state.Phase = tc.phase
		if err := state.save(); err != nil {
			t.Fatal(err)
		}
		export(tc.phase, tc.want...)
		raw, err := runProjectCLI("-export-ca")
		if err != nil {
			t.Fatal(err)
		}
		assertPublicBundle(t, raw, tc.want[0])
	}

	state.Phase = "active"
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "bundle.pem")
	parent, err := filepath.EvalSymlinks(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	wantOutput := filepath.Join(parent, filepath.Base(output))
	raw, err := runProjectCLI("-export-ca", "-overlap", "-cert-file", output, "-json")
	if err != nil {
		t.Fatal(err)
	}
	var report caExportReport
	if err := json.Unmarshal(raw, &report); err != nil || !fileio.SamePath(report.CertFile, wantOutput) ||
		report.PEM != "" || len(report.Certificates) != 2 {
		t.Fatalf("unexpected bundle file report: %s (%v)", raw, err)
	}
	assertPublicBundle(t, testutil.ReadFile(t, output), state.NextSHA, state.OldSHA256)
	if _, err := runProjectCLI("-export-ca", "-overlap", "-cert-file", oldFile); err == nil {
		t.Fatal("bundle export could overwrite the old root")
	}
	if err := os.WriteFile(oldFile, testutil.ReadFile(t, nextFile), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := runProjectCLI("-export-ca", "-overlap", "-cert-file", output); err == nil || len(raw) != 0 {
		t.Fatalf("bundle included a replacement root: %q (%v)", raw, err)
	}
	assertPublicBundle(t, testutil.ReadFile(t, output), state.NextSHA, state.OldSHA256)
	if err := os.Remove(oldFile); err != nil {
		t.Fatal(err)
	}
	state.Phase = "retired"
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	export("retired", state.NextSHA)
}

func assertPublicBundle(t *testing.T, data []byte, expected ...string) {
	t.Helper()
	for _, want := range expected {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || certificate.Fingerprint(block.Bytes) != want {
			t.Fatalf("expected public CA with fingerprint %s in bundle", want)
		}
		data = rest
	}
	if len(bytes.TrimSpace(data)) != 0 {
		t.Fatal("unexpected extra material in public bundle")
	}
}
