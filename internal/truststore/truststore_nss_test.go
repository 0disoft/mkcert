package truststore

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestChromiumNSSDatabaseSelection(t *testing.T) {
	for _, tc := range []struct {
		name, legacy, current string
		wantLegacy            bool
		emptyLegacyDir        bool
		customXDG             bool
	}{
		{name: "legacy only", legacy: "cert9.db", wantLegacy: true},
		{name: "current only", current: "cert9.db"},
		{name: "both directories", legacy: "cert9.db", current: "cert9.db", wantLegacy: true},
		{name: "legacy directory without a database", current: "cert9.db", emptyLegacyDir: true, wantLegacy: true},
		{name: "legacy DBM profile", legacy: "cert8.db", current: "cert9.db", wantLegacy: true},
		{name: "custom XDG data directory", current: "cert9.db", customXDG: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			legacy := filepath.Join(home, ".pki/nssdb")
			current := filepath.Join(home, ".local/share/pki/nssdb")
			var dataHome string
			if tc.customXDG {
				dataHome = filepath.Join(home, "xdg data")
				current = filepath.Join(dataHome, "pki/nssdb")
			}
			if tc.emptyLegacyDir {
				if err := os.MkdirAll(legacy, 0700); err != nil {
					t.Fatal(err)
				}
			}
			for dir, database := range map[string]string{legacy: tc.legacy, current: tc.current} {
				if database == "" {
					continue
				}
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, database), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			active := nssDatabasePaths("linux", home, dataHome, false)
			if slices.Contains(active, legacy) != tc.wantLegacy || slices.Contains(active, current) == tc.wantLegacy {
				t.Fatalf("unexpected active paths: %v", active)
			}
			if !slices.Contains(active, filepath.Join(home, "snap/chromium/current/.pki/nssdb")) || !slices.Contains(active, "/etc/pki/nssdb") {
				t.Fatalf("lost snap or system profiles: %v", active)
			}
			uninstall := nssDatabasePaths("linux", home, dataHome, true)
			if !slices.Contains(uninstall, legacy) || !slices.Contains(uninstall, current) {
				t.Fatalf("uninstall omitted inactive path: %v", uninstall)
			}
		})
	}
}
