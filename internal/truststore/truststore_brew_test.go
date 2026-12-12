//go:build linux || darwin

package truststore

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBrewCertutilDiscovery(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TEST_NSS_PREFIX", dir)
	tool := filepath.Join(dir, "bin", "certutil")
	if err := os.Mkdir(filepath.Dir(tool), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	brew := filepath.Join(dir, "brew")
	if err := os.WriteFile(brew, []byte("#!/bin/sh\necho warning >&2\necho \"$TEST_NSS_PREFIX\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := brewCertutil(time.Second); err != nil || got != tool {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(brew, []byte("#!/bin/sh\nexec sleep 4\n"), 0700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if got, err := brewCertutil(200 * time.Millisecond); got != "" || err == nil || inspectionFailure(err) != DiagnosisTimeout || time.Since(start) >= 3*time.Second {
		t.Fatal(got, err, time.Since(start))
	}
}
