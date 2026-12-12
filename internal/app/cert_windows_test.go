package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"filippo.io/mkcert/internal/testutil"
)

func TestFailedCAPublicationRollsBackNewKey(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, rootName)
	fixture := []byte("certificate destination held by another writer")
	if err := os.WriteFile(certPath, fixture, 0600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(certPath)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := &mkcert{CAROOT: dir, ecdsa: true}
	// Model a destination becoming unavailable after initializeCA's preflight.
	_, err = m.newCA()
	if closeErr := windows.CloseHandle(handle); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err == nil || !strings.Contains(err.Error(), "after writing 1 of 2 outputs") {
		t.Fatalf("expected a failure after publishing the key, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, rootKeyName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed publication left a new CA key: %v", err)
	}
	if !bytes.Equal(testutil.ReadFile(t, certPath), fixture) {
		t.Fatal("unavailable destination was changed")
	}
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	if _, err := m.loadSigningCA(true); err != nil {
		t.Fatalf("CA initialization could not be retried: %v", err)
	}
}

func TestWindowsSigningKeysRestrictInheritedAccess(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;OICI;GR;;;AU)")
	if err != nil {
		t.Fatal(err)
	}
	permissions, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, permissions, nil); err != nil {
		t.Fatal(err)
	}
	assertRestricted := func(t *testing.T, path string) {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		bits, _, err := sd.Control()
		if err != nil {
			t.Fatal(err)
		}
		if bits&windows.SE_DACL_PROTECTED == 0 || strings.Contains(sd.String(), ";;;AU)") {
			t.Fatalf("%s did not restrict inherited permissions", filepath.Base(path))
		}
	}
	caDir := filepath.Join(parent, "caroot")
	m := &mkcert{CAROOT: caDir, ecdsa: true}
	if _, err := m.initializeCA(); err != nil {
		t.Fatal(err)
	}
	t.Run("legacy root", func(t *testing.T) { assertRestricted(t, filepath.Join(caDir, rootKeyName)) })
	t.Run("imported root", func(t *testing.T) {
		root := filepath.Join(parent, "state")
		_, ok := managedTestCLI(t, root, nil)
		r := ok("init", "--from-caroot", caDir)
		store, err := openManagedStore(root, "dev", false)
		if err != nil {
			t.Fatal(err)
		}
		assertRestricted(t, filepath.Join(store.keyDir(r.State.Current), rootKeyName))
	})
	t.Run("verifier", func(t *testing.T) {
		path := filepath.Join(parent, "verifier.key")
		if _, err := generateManagedVerifier(path); err != nil {
			t.Fatal(err)
		}
		assertRestricted(t, path)
	})
}
