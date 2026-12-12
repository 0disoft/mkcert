package app

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/truststore"
)

func TestRotationTrustStatusReadOnly(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CAROOT", filepath.Join(dir, "idle"))
	t.Setenv("LocalAppData", dir)
	t.Setenv("XDG_DATA_HOME", dir)
	for _, flags := range [][]string{{"-check-trust"}, {"-status", "-check-trust"}, {"-rotate-ca", "prepare", "-check-trust"}} {
		if _, err := parseCommand(flags, io.Discard); err == nil {
			t.Fatalf("accepted %v", flags)
		}
	}
	cmd, err := parseCommand([]string{"-rotate-ca", "status", "-check-trust", "-json"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	idle, err := cmd.rotateCA(cmd.action)
	if err != nil || idle.Phase != "idle" || len(idle.LiveTrust) != 2 || idle.LiveTrust[0].State != "not_prepared" {
		t.Fatalf("unexpected idle status: %+v (%v)", idle, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("status created state: %v (%v)", entries, err)
	}

	old, oldFile := newTestPublicCA(t)
	oldDir, err := fileio.ResolvedPath(filepath.Dir(oldFile))
	if err != nil {
		t.Fatal(err)
	}
	next, nextFile := newTestPublicCA(t)
	nextDir, err := fileio.ResolvedPath(filepath.Dir(nextFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAROOT", oldDir)
	t.Setenv("TRUST_STORES", "none")
	loc := truststore.Location{Store: "nss", Path: filepath.Join(dir, "unavailable-profile")}
	state := rotationState{Version: 1, Phase: "prepared", OldDir: oldDir, NextDir: nextDir,
		OldSHA256: certificate.Fingerprint(old.Raw), NextSHA: certificate.Fingerprint(next.Raw), Stores: []string{"nss"}, Verified: []truststore.Location{loc}}
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	path, err := publicTrustReceiptPath(state.OldSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	receipt := publicTrustReceipt{Version: 1, SHA256: state.OldSHA256, Certificate: old.Raw, Entries: []trustOwnership{{loc, "pending"}}}
	if err := writeCAState(path, receipt); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{filepath.Join(oldDir, rootKeyName), filepath.Join(nextDir, rootKeyName)} {
		if err := os.Remove(key); err != nil {
			t.Fatal(err)
		}
	}
	plain, err := (&mkcert{}).rotateCA(commandRotationStatus)
	if err != nil || plain.LiveTrust != nil || plain.Retirement != nil {
		t.Fatalf("unexpected default status: %+v (%v)", plain, err)
	}
	checked, err := cmd.rotateCA(cmd.action)
	if err == nil || checked.Phase != "prepared" || len(checked.LiveTrust) != 2 {
		t.Fatalf("unexpected live status: %+v (%v)", checked, err)
	}
	for i, want := range []string{"pending", "unrecorded"} {
		result := checked.LiveTrust[i]
		found := false
		for _, row := range result.Stores {
			if row.Path == loc.Path && row.Store == loc.Store {
				found = row.State == "error" && row.Registered == nil && row.Trusted == nil && row.Ownership == want && !row.Owned
			}
		}
		if result.State != "check_failed" || !found {
			t.Fatalf("missing unavailable recorded store: %+v", result)
		}
	}
	persisted, _, err := loadTrustReceipt(path, state.OldSHA256)
	if err != nil || len(persisted.Entries) != 1 || persisted.ownership(loc) != "pending" {
		t.Fatalf("status changed the receipt: %+v (%v)", persisted, err)
	}
	if _, err := os.Stat(filepath.Join(oldDir, rotationLockName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status wrote a rotation lock: %v", err)
	}
}

func TestRetirementRecordsPerStoreBeforeForgettingOwnership(t *testing.T) {
	old, _ := newTestPublicCA(t)
	first := truststore.Location{Store: "system", Path: "store-one"}
	second := truststore.Location{Store: "nss", Path: "store-two"}
	receipt := publicTrustReceipt{Version: 1, SHA256: certificate.Fingerprint(old.Raw), Certificate: old.Raw,
		Entries: []trustOwnership{{first, "owned"}, {second, "owned"}}}
	dir := t.TempDir()
	receiptPath := filepath.Join(dir, "receipt.json")
	if err := writeCAState(receiptPath, receipt); err != nil {
		t.Fatal(err)
	}
	report := publicTrustReport{Version: 1, SHA256: receipt.SHA256}
	state := rotationState{Version: 1, Phase: "retiring", OldDir: dir, OldSHA256: receipt.SHA256, NextSHA: "next"}
	path := filepath.Join(dir, rotationRetirementName)
	record := rotationRetirement{Version: 1, OldSHA256: state.OldSHA256, NextSHA: state.NextSHA, Stores: []publicTrustResult{}}
	save := func(row publicTrustResult) error { return record.saveStore(path, row) }
	registered, removals := true, 0
	target := truststore.Target{Store: first.Store, Path: first.Path, Inspect: func() (truststore.State, error) {
		return truststore.State{Registered: registered, Trusted: registered}, nil
	}, Remove: func() error {
		registered = false
		removals++
		return nil
	}}
	saveErr := errors.New("simulated retirement write failure")
	_, err := applyPublicTrust(report, &receipt, receiptPath, []truststore.Target{target}, true, false, func(row publicTrustResult) error {
		if err := save(row); err != nil {
			return err
		}
		return saveErr
	})
	if !errors.Is(err, saveErr) || !receipt.owns(first) || removals != 1 {
		t.Fatalf("a failed retirement lost the receipt or repeated removal: %v, %+v, %d", err, receipt, removals)
	}
	persisted, _, err := loadTrustReceipt(receiptPath, receipt.SHA256)
	if err != nil || !persisted.owns(first) {
		t.Fatalf("ownership was erased before retirement was fully recorded: %+v (%v)", persisted, err)
	}
	if _, err := applyPublicTrust(report, &persisted, receiptPath, []truststore.Target{target}, true, false, save); err == nil {
		t.Fatal("expected missing second store to fail")
	}
	onDisk, err := state.loadRetirement()
	if err != nil || onDisk == nil || len(onDisk.Stores) != 2 ||
		onDisk.Stores[0].Disposition != "removed" || onDisk.Stores[1].Disposition != "recheck_required" ||
		persisted.owns(first) || !persisted.owns(second) || removals != 1 {
		t.Fatalf("unexpected outcomes after partial retry: %+v (%v), %+v", onDisk, err, persisted)
	}
	absent := truststore.Target{Store: second.Store, Path: second.Path, Inspect: func() (truststore.State, error) {
		return truststore.State{}, nil
	}}
	if _, err := applyPublicTrust(report, &persisted, receiptPath, []truststore.Target{absent}, true, false, save); err != nil {
		t.Fatal(err)
	}
	onDisk, err = state.loadRetirement()
	if err != nil || onDisk == nil || len(onDisk.Stores) != 2 ||
		onDisk.Stores[0].Disposition != "removed" || onDisk.Stores[1].Disposition != "already_absent" || len(persisted.Entries) != 0 {
		t.Fatalf("retry did not retain both outcomes: %+v (%v), %+v", onDisk, err, persisted)
	}
}
