package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestPublicCA(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	ca := &mkcert{CAROOT: t.TempDir(), ecdsa: true}
	if _, err := ca.loadSigningCA(true); err != nil {
		t.Fatal(err)
	}
	return ca.caCert, filepath.Join(ca.CAROOT, rootName)
}

func TestPublicTrustPlanValidatesCertificateAndFingerprint(t *testing.T) {
	ca, file := newTestPublicCA(t)
	root := filepath.Join(t.TempDir(), "unused")
	t.Setenv("CAROOT", root)
	t.Setenv("LocalAppData", root)
	t.Setenv("XDG_DATA_HOME", root)
	t.Setenv("TRUST_STORES", "none")

	hash := fingerprint(ca.Raw)
	cmd, err := parseCommand([]string{"-plan", "-trust-ca", file, "-sha256", strings.ToUpper(hash), "-json"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmd.run(&out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report publicTrustReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Action != "plan_register" || report.SHA256 != hash {
		t.Fatalf("unexpected plan: %s (%v)", &out, err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("plan created state: %v", err)
	}
	stateDir, err := publicTrustStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("plan created a trust receipt directory: %v", err)
	}
	if _, err := readPublicRoot(file, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("unexpected fingerprint validation: %v", err)
	}
	mixed := append(readTestFile(t, file), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0}})...)
	unsafeFile := filepath.Join(t.TempDir(), "mixed.pem")
	if err := os.WriteFile(unsafeFile, mixed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicRoot(unsafeFile, hash); err == nil {
		t.Fatal("accepted a PEM file containing another block")
	}
}

func TestPublicTrustTracksOnlyNewEntriesAndResumesRemoval(t *testing.T) {
	ca, _ := newTestPublicCA(t)
	existing := trustTarget{store: "system", path: "existing", inspect: func() (trustState, error) {
		return trustState{registered: true, trusted: true}, nil
	}, installNew: func() (bool, error) {
		t.Fatal("reinstalled an existing entry")
		return false, nil
	}, remove: func() error {
		t.Fatal("removed an existing entry")
		return nil
	}}
	added, failRemove := false, true
	newTarget := trustTarget{store: "nss", path: "profile", inspect: func() (trustState, error) {
		return trustState{registered: added, trusted: added}, nil
	}, installNew: func() (bool, error) {
		added = true
		return true, nil
	}, remove: func() error {
		if failRemove {
			return errors.New("simulated removal error")
		}
		added = false
		return nil
	}}
	hash := fingerprint(ca.Raw)
	receipt := publicTrustReceipt{Version: 1, SHA256: hash, Certificate: ca.Raw}
	path := filepath.Join(t.TempDir(), "receipt.json")
	report := publicTrustReport{Version: 1, SHA256: hash}
	targets := []trustTarget{existing, newTarget}
	if plan, err := applyPublicTrust(report, &receipt, path, targets, false, true, nil); err != nil || plan.Stores[1].State != "would_register" || added {
		t.Fatalf("unexpected registration plan: %+v, %v", plan, err)
	}
	if result, err := applyPublicTrust(report, &receipt, path, targets, false, false, nil); err != nil ||
		result.Stores[0].Owned || !result.Stores[1].Owned || !added {
		t.Fatalf("unexpected registration: %+v, %v", result, err)
	}
	persisted, _, err := loadTrustReceipt(path, hash)
	if err != nil || len(persisted.Entries) != 1 || !persisted.owns(newTarget.publicLocation()) {
		t.Fatalf("unexpected receipt: %+v, %v", persisted, err)
	}
	if _, err := applyPublicTrust(report, &persisted, path, targets, true, false, nil); err == nil || !added {
		t.Fatalf("unexpected removal error: %v", err)
	}
	persisted, _, err = loadTrustReceipt(path, hash)
	if err != nil || !persisted.owns(newTarget.publicLocation()) {
		t.Fatalf("lost ownership after removal failed: %+v, %v", persisted, err)
	}
	failRemove = false
	if result, err := applyPublicTrust(report, &persisted, path, targets, true, false, nil); err != nil ||
		added || len(result.Stores) != 1 || result.Stores[0].State != "removed" || len(persisted.Entries) != 0 {
		t.Fatalf("unexpected removal: %+v, %v", result, err)
	}
}

func TestPublicTrustPreservesUnconfirmedRegistration(t *testing.T) {
	target := trustTarget{store: "system", path: "root", inspect: func() (trustState, error) {
		return trustState{registered: true, trusted: true}, nil
	}, remove: func() error {
		t.Fatal("removed a registration not confirmed as owned")
		return nil
	}}
	var receipt publicTrustReceipt
	receipt.setOwnership(target.publicLocation(), "pending")
	result := removePublicTrustTarget(target, &receipt, false)
	if result.State != "preserved" || result.Disposition != "preserved_unconfirmed" ||
		result.Owned || result.Ownership != "pending" || len(receipt.Entries) != 1 {
		t.Fatalf("unexpected unconfirmed removal result: %+v", result)
	}
}

func TestRotationRejectsReplacementCAForActivePointer(t *testing.T) {
	old, oldFile := newTestPublicCA(t)
	next, nextFile := newTestPublicCA(t)
	oldDir, err := resolvedPath(filepath.Dir(oldFile))
	if err != nil {
		t.Fatal(err)
	}
	nextDir, err := resolvedPath(filepath.Dir(nextFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAROOT", oldDir)
	state := rotationState{Version: 1, Phase: "active", OldDir: oldDir, NextDir: nextDir,
		OldSHA256: fingerprint(old.Raw), NextSHA: fingerprint(next.Raw),
		Stores: []string{"system"}, Verified: []trustLocation{{Store: "system", Path: "root"}}}
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	if selected, err := resolveActiveCA(oldDir); err != nil || !samePath(selected.dir, nextDir) {
		t.Fatalf("active CAROOT = %q, %v", selected.dir, err)
	}
	if err := os.WriteFile(nextFile, readTestFile(t, oldFile), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveActiveCA(oldDir); err == nil || !strings.Contains(err.Error(), "CA fingerprint changed") {
		t.Fatalf("unexpected active CA verification: %v", err)
	}
}

func TestRotationCompletesReservedKeyOnlyCA(t *testing.T) {
	old, oldFile := newTestPublicCA(t)
	oldDir, err := resolvedPath(filepath.Dir(oldFile))
	if err != nil {
		t.Fatal(err)
	}
	nextDir, err := resolvedPath(filepath.Join(t.TempDir(), "next"))
	if err != nil {
		t.Fatal(err)
	}
	state := rotationState{OldDir: oldDir, OldSHA256: fingerprint(old.Raw), NextDir: nextDir}
	if err := state.reserveNext(); err != nil {
		t.Fatal(err)
	}
	candidate := &mkcert{CAROOT: nextDir, ecdsa: true, recoverRotationCA: true}
	priv, err := generateKey(candidate.ecdsa, true)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	keyPath := filepath.Join(nextDir, rootKeyName)
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := candidate.loadSigningCA(true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readTestFile(t, keyPath), keyPEM) {
		t.Fatal("rotation recovery replaced the original key")
	}
}

func TestManagedNSSNicknameListing(t *testing.T) {
	names, err := nssNicknames("\nCertificate Nickname             Trust Attributes\n                                 SSL,S/MIME,JAR/XPI\n\nDevelopment Root  C,,\nSystem Root  CT,C,C\n")
	if err != nil || len(names) != 2 || names[0] != "Development Root" || names[1] != "System Root" {
		t.Fatalf("unexpected NSS names: %v, %v", names, err)
	}
	if _, err := nssNicknames("unexpected output\n"); err == nil {
		t.Fatal("accepted unrecognized NSS listing")
	}
}
