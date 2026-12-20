package app

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsDockerBindPath(t *testing.T) {
	for source, want := range map[string]string{
		"/mnt/c":                          "c:/",
		"/mnt/D/Dev Files/tls":            "D:/Dev Files/tls",
		"/run/desktop/mnt/host/c/dev/tls": "c:/dev/tls",
		"C:/dev/tls":                      "C:/dev/tls",
	} {
		got, err := dockerBindPath(t.Context(), source)
		if err != nil || filepath.Clean(got) != filepath.FromSlash(want) {
			t.Errorf("%q: got %q, %v, want %q", source, got, err, want)
		}
	}
	for _, source := range []string{"/mnt/", "/mnt/ca/data", "/mnt/1/data", "/mnt/wsl/project", "/tmp/data", "relative"} {
		if _, err := dockerBindPath(t.Context(), source); err == nil {
			t.Errorf("accepted unmapped source %q", source)
		}
	}
}

func TestWindowsDockerWSLBindInventory(t *testing.T) {
	root := t.TempDir()
	artifact := filepath.Join(root, "app")
	volume := filepath.VolumeName(root)
	source := "/mnt/" + strings.ToLower(strings.TrimSuffix(volume, ":")) + filepath.ToSlash(strings.TrimPrefix(artifact, volume)) + "/certificates"
	data, err := json.Marshal(map[string]any{"ID": "container", "Project": "demo", "Mounts": []map[string]string{{"Type": "bind", "Source": source}}})
	if err != nil {
		t.Fatal(err)
	}
	inventory := managedDockerInventory{projects: make(map[string]bool)}
	if err := inventory.readContainers(t.Context(), data, []string{"container"}, make(map[string]struct{})); err != nil {
		t.Fatal(err)
	}
	if !inventory.projects["demo"] || !inventory.bindsArtifact(artifact) || inventory.bindsArtifact(filepath.Join(root, "other")) {
		t.Fatalf("incorrect inventory for %q: %+v", source, inventory)
	}
}
