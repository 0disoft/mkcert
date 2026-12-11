package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPEMReadersRejectOversizedInputs(t *testing.T) {
	dir := t.TempDir()
	ca := &mkcert{CAROOT: dir}
	root, rootKey := filepath.Join(dir, rootName), filepath.Join(dir, rootKeyName)
	for _, name := range []string{root, rootKey} {
		if err := os.WriteFile(name, bytes.Repeat([]byte(" "), (1<<20)+1), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		read func() error
	}{
		{"public CA", func() error { _, err := ca.loadPublicCA(false); return err }},
		{"private CA", func() error { _, err := readCAKey(rootKey); return err }},
		{"existing pair certificate", func() error { _, _, err := readPEMPair([]string{root, rootKey}); return err }},
		{"existing pair key", func() error {
			_, _, err := readPEMPair([]string{filepath.Join(dir, "missing.pem"), rootKey})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.read(); err == nil || !strings.Contains(err.Error(), "exceeds") {
				t.Fatalf("expected an input-size error: %v", err)
			}
		})
	}
}
