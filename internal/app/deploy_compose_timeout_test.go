//go:build linux || darwin

package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDockerComposeInheritedPipeTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\nsleep 6 &\nwait\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runDockerCompose(ctx, dir, "config")
	if elapsed := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || elapsed >= 5*time.Second {
		t.Fatalf("Docker timeout returned after %v: %v", elapsed, err)
	}
}
