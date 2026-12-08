package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMissingWindowsLocalAppDataDoesNotUseWorkingDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CAROOT", "")
	t.Setenv("LocalAppData", "")
	t.Setenv("TRUST_STORES", "none")
	if path := getCAROOT(); path != "" {
		t.Fatalf("unexpected default CA path: %q", path)
	}
	if err := (&mkcert{ecdsa: true}).run(commandIssue, []string{"localhost"}); err == nil || !strings.Contains(err.Error(), "set CAROOT") {
		t.Fatalf("expected error for unavailable default CA location, got %v", err)
	}
	if _, err := os.Stat("mkcert"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected CA location in working directory: %v", err)
	}

	t.Setenv("CAROOT", filepath.Join("overrides", "fixture-ca"))
	if path := getCAROOT(); path != filepath.Join("overrides", "fixture-ca") {
		t.Fatalf("explicit CAROOT changed: %q", path)
	}
}
