package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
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
	if !bytes.Equal(readTestFile(t, certPath), fixture) {
		t.Fatal("unavailable destination was changed")
	}
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	if _, err := m.loadSigningCA(true); err != nil {
		t.Fatalf("CA initialization could not be retried: %v", err)
	}
}
