package app

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofrs/flock"

	"filippo.io/mkcert/internal/certificate"
)

func TestCommandKeepsIssuerAcrossActivation(t *testing.T) {
	old, oldFile := newTestPublicCA(t)
	next, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, filepath.Dir(oldFile), certificate.Fingerprint(old.Raw), filepath.Dir(nextFile), certificate.Fingerprint(next.Raw))
	state.Version, state.BaseDir, state.Generation, state.Revision = 2, state.OldDir, 1, 1
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAROOT", state.BaseDir)
	m := &mkcert{exportOverlap: true, jsonOutput: true}
	if err := m.selectCA(); err != nil {
		t.Fatal(err)
	}
	if err := state.setPhase("active"); err != nil {
		t.Fatal(err)
	}
	// This command resolved the CA before activation, while a new CLI
	// invocation resolves it after activation.
	var output bytes.Buffer
	if err := m.exportCA(&output); err != nil {
		t.Fatal(err)
	}
	assertSelectedBundle(t, output.Bytes(), "prepared", state.OldSHA256, state.NextSHA)
	active, err := runProjectCLI("-export-ca", "-overlap", "-json")
	if err != nil {
		t.Fatal(err)
	}
	assertSelectedBundle(t, active, "active", state.NextSHA, state.OldSHA256)
}

func TestTrustWriteRequiresCurrentIssuerRevision(t *testing.T) {
	old, oldFile := newTestPublicCA(t)
	next, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, filepath.Dir(oldFile), certificate.Fingerprint(old.Raw), filepath.Dir(nextFile), certificate.Fingerprint(next.Raw))
	state.Version, state.BaseDir, state.Generation, state.Revision = 2, state.OldDir, 1, 1
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	before, err := resolveActiveCA(state.BaseDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"active", "prepared"} {
		if err := state.setPhase(phase); err != nil {
			t.Fatal(err)
		}
		if err := before.withCurrentIssuer(before.certificate, func() error {
			t.Fatal("trust write reached with a stale rotation snapshot")
			return nil
		}); err == nil || !strings.Contains(err.Error(), "CA rotation changed before updating trust") {
			t.Fatalf("after %s, unexpected stale selection error: %v", phase, err)
		}
	}
	current, err := resolveActiveCA(state.BaseDir)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	if err := current.withCurrentIssuer(current.certificate, func() error {
		called = true
		competing := flock.New(filepath.Join(state.BaseDir, rotationLockName))
		defer competing.Close()
		if locked, err := competing.TryLock(); err != nil || locked {
			t.Fatalf("competing rotation acquired the trust write lock: locked=%t, err=%v", locked, err)
		}
		return nil
	}); err != nil || !called {
		t.Fatalf("current rotation refused trust write: called=%t, err=%v", called, err)
	}
}

func TestLegacyOverlapUsesTheSelectedGeneration(t *testing.T) {
	first, firstFile := newTestPublicCA(t)
	second, secondFile := newTestPublicCA(t)
	third, thirdFile := newTestPublicCA(t)
	retired := rotationTestState(t, filepath.Dir(firstFile), certificate.Fingerprint(first.Raw), filepath.Dir(secondFile), certificate.Fingerprint(second.Raw))
	retired.Phase = "retired"
	prepared := rotationTestState(t, retired.NextDir, retired.NextSHA, filepath.Dir(thirdFile), certificate.Fingerprint(third.Raw))
	for _, state := range []rotationState{retired, prepared} {
		if err := state.save(); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CAROOT", retired.OldDir)
	output, err := runProjectCLI("-export-ca", "-overlap", "-json")
	if err != nil {
		t.Fatal(err)
	}
	assertSelectedBundle(t, output, "prepared", prepared.OldSHA256, prepared.NextSHA)
}

func TestTrustWriteLocksRelativeLegacyCAROOTOnce(t *testing.T) {
	old, oldFile := newTestPublicCA(t)
	next, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, filepath.Dir(oldFile), certificate.Fingerprint(old.Raw), filepath.Dir(nextFile), certificate.Fingerprint(next.Raw))
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(state.OldDir))
	base := filepath.Base(state.OldDir)
	selected, err := resolveActiveCA(base)
	if err != nil || selected.dir != base {
		t.Fatalf("relative CAROOT resolved to %q: %v", selected.dir, err)
	}
	called := false
	if err := selected.withCurrentIssuer(selected.certificate, func() error {
		called = true
		return nil
	}); err != nil || !called {
		t.Fatalf("relative CAROOT refused trust write: called=%t, err=%v", called, err)
	}
}

func assertSelectedBundle(t *testing.T, output []byte, phase string, active, other string) {
	t.Helper()
	var report caExportReport
	if err := json.Unmarshal(output, &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != 1 || report.Phase != phase || len(report.Certificates) != 2 ||
		!report.Certificates[0].Active || report.Certificates[0].SHA256 != active ||
		report.Certificates[1].Active || report.Certificates[1].SHA256 != other {
		t.Fatalf("unexpected rotation bundle: %s", output)
	}
	assertPublicBundle(t, []byte(report.PEM), active, other)
}
