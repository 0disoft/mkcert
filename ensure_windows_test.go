package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestEnsureRestoresCertWhenWindowsKeyPublicationFails(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	previous := []outputFile{{cert, []byte("old cert"), 0644}, {key, []byte("old key"), 0600}}
	if err := writeFiles(previous); err != nil {
		t.Fatal(err)
	}

	keyPath, err := windows.UTF16PtrFromString(key)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(keyPath, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)

	err = writeEnsuredPair([]outputFile{{cert, []byte("replacement cert"), 0644}, {key, []byte("replacement key"), 0600}})
	if err == nil || !strings.Contains(err.Error(), "after writing 1 of 2 outputs") {
		t.Fatalf("expected a failure after publishing the certificate: %v", err)
	}
	for _, old := range previous {
		if !bytes.Equal(readTestFile(t, old.path), old.data) {
			t.Fatalf("original file was not preserved: %s", old.path)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected staged files: %v, %v", entries, err)
	}
}
