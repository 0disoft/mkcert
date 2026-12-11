package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJSONInputsEnforceFileSizeLimits(t *testing.T) {
	for _, tc := range []struct {
		name, fixture string
		limit         int
		read          func(string) error
	}{
		{"managed manifest", `{"schema_version":6,"ca_id":"dev","project_id":"app","certificates":[{"id":"web","names":["localhost"]}]}`, maxCAStateSize, func(path string) error {
			_, err := loadManagedProject(path, "dev")
			return err
		}},
		{"legacy manifest", `{"schema_version":1,"entries":[{"id":"web","names":["localhost"],"cert_file":"web.pem","key_file":"web-key.pem"}]}`, 16 << 20, func(path string) error {
			_, err := readProject(path)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifest.json")
			data := append([]byte(tc.fixture), bytes.Repeat([]byte(" "), tc.limit-len(tc.fixture)+1)...)
			if err := os.WriteFile(path, data[:tc.limit], 0600); err != nil {
				t.Fatal(err)
			}
			if err := tc.read(path); err != nil {
				t.Fatalf("valid manifest at the size limit was rejected: %v", err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := tc.read(path); err == nil || !strings.Contains(err.Error(), "exceeds") {
				t.Fatalf("oversized manifest was accepted: %v", err)
			}
		})
	}
}
