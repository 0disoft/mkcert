//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOptionalTrustToolReportsPermissionFailureFromOneInvocation(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "invocations")
	err := runTrustTool("/bin/sh", []string{"-c",
		`printf '%s\n' ran >> "$1"; printf '%s\n' SEC_ERROR_READ_ONLY >&2; exit 1`,
		"mkcert-trust-test", marker,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "SEC_ERROR_READ_ONLY") {
		t.Fatalf("expected permission diagnostic, got %v", err)
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "ran\n" {
		t.Fatalf("expected a single invocation, got %q: %v", data, err)
	}
}
