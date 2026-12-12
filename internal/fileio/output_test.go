package fileio

import (
	"os"
	"path/filepath"
	"testing"

	"filippo.io/mkcert/internal/testutil"
)

func TestWriteFilesStagesAllOutputsBeforeReplacing(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(first, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	err := WriteFiles([]Output{
		{Path: first, Data: []byte("replacement"), Mode: 0644},
		{Path: filepath.Join(dir, "absent", "key.pem"), Data: []byte("key"), Mode: 0600},
	})
	if err == nil || string(testutil.ReadFile(t, first)) != "original" {
		t.Fatalf("invalid output should leave the original file intact: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected staged files: %v, %v", entries, err)
	}
}
