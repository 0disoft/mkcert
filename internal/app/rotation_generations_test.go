package app

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/testutil"
)

func TestMigrateLegacyRotationChain(t *testing.T) {
	first, firstFile := newTestPublicCA(t)
	second, secondFile := newTestPublicCA(t)
	third, thirdFile := newTestPublicCA(t)
	initial := rotationTestState(t, filepath.Dir(firstFile), certificate.Fingerprint(first.Raw), filepath.Dir(secondFile), certificate.Fingerprint(second.Raw))
	inProgress := rotationTestState(t, initial.NextDir, initial.NextSHA, filepath.Dir(thirdFile), certificate.Fingerprint(third.Raw))
	initial.Phase, inProgress.Phase = "retired", "active"
	for _, state := range []rotationState{initial, inProgress} {
		if err := state.save(); err != nil {
			t.Fatal(err)
		}
		if err := writeCAState(filepath.Join(state.NextDir, rotationOwnerName), rotationOwner{OldDir: state.OldDir, OldSHA256: state.OldSHA256}); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CAROOT", initial.OldDir)
	baseFile := filepath.Join(initial.OldDir, rotationStateName)
	before := testutil.ReadFile(t, baseFile)
	if _, err := runProjectCLI("-rotate-ca", "migrate"); err == nil || !strings.Contains(err.Error(), "finish the legacy rotation") {
		t.Fatalf("migrating an unfinished chain: %v", err)
	}
	if !bytes.Equal(testutil.ReadFile(t, baseFile), before) {
		t.Fatal("failed migration changed the base state")
	}
	if err := inProgress.setPhase("retired"); err != nil {
		t.Fatal(err)
	}
	childFile := filepath.Join(inProgress.OldDir, rotationStateName)
	childBefore := testutil.ReadFile(t, childFile)
	if _, err := runProjectCLI("-rotate-ca", "migrate"); err != nil {
		t.Fatal(err)
	}
	state, err := loadRotation(initial.OldDir)
	if err != nil || state.Version != 2 || state.Generation != 2 || state.Phase != "retired" ||
		len(state.History) != 1 || state.History[0].OldSHA256 != initial.OldSHA256 ||
		state.OldSHA256 != inProgress.OldSHA256 || state.NextSHA != inProgress.NextSHA {
		t.Fatalf("unexpected migrated state: %+v (%v)", state, err)
	}
	if !bytes.Equal(testutil.ReadFile(t, childFile), childBefore) {
		t.Fatal("migration rewrote a completed legacy generation")
	}
	selected, err := resolveActiveCA(initial.OldDir)
	if err != nil || !fileio.SamePath(selected.dir, inProgress.NextDir) || len(selected.protectedDirs) != 3 {
		t.Fatalf("unexpected active generation: %q %v (%v)", selected.dir, selected.protectedDirs, err)
	}
	raw, err := runProjectCLI("-export-ca", "-overlap", "-json")
	var bundle caExportReport
	if err != nil || json.Unmarshal(raw, &bundle) != nil || bundle.Phase != "retired" ||
		len(bundle.Certificates) != 1 || bundle.Certificates[0].SHA256 != inProgress.NextSHA {
		t.Fatalf("unexpected export after migration: %s (%v)", raw, err)
	}
	migrated := testutil.ReadFile(t, baseFile)
	if _, err := runProjectCLI("-rotate-ca", "migrate"); err != nil || !bytes.Equal(testutil.ReadFile(t, baseFile), migrated) {
		t.Fatalf("repeating migration changed the state: %v", err)
	}
	t.Setenv("CAROOT", inProgress.NextDir)
	if _, err := runProjectCLI("-rotate-ca", "status"); err == nil || !strings.Contains(err.Error(), "rotation managed from CAROOT") {
		t.Fatalf("migrated successor can manage rotation independently: %v", err)
	}
}

func TestMigratePreparingRotationCanResumeReservation(t *testing.T) {
	old, file := newTestPublicCA(t)
	base, err := fileio.ResolvedPath(filepath.Dir(file))
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(base, "next")
	state := rotationState{Version: 1, Phase: "preparing", OldDir: base, OldSHA256: certificate.Fingerprint(old.Raw),
		NextDir: next, ECDSA: true, Stores: []string{"java"}}
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	if err := state.reserveNext(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAROOT", base)
	t.Setenv("JAVA_HOME", "")
	t.Setenv("LocalAppData", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	if _, err := runProjectCLI("-rotate-ca", "migrate"); err != nil {
		t.Fatal(err)
	}
	if _, err := runProjectCLI("-rotate-ca", "prepare"); err == nil {
		t.Fatal("fixture should stop at the unavailable Java trust store")
	}
	state, err = loadRotation(base)
	if err != nil || state.Version != 2 || state.Generation != 1 || state.Phase != "preparing" || state.NextSHA == "" {
		t.Fatalf("did not resume the reserved CA: %+v (%v)", state, err)
	}
	if _, err := rotationCA(next, state.NextSHA, true, true); err != nil {
		t.Fatal(err)
	}
}
