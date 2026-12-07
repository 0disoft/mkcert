package main

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxAnchorMatchesOnlyExactSingleCertificate(t *testing.T) {
	dir := t.TempDir()
	ca := testTrustCA(t, "first CA")
	other := testTrustCA(t, "other CA")
	encode := func(der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	for _, fixture := range []struct {
		name    string
		data    []byte
		matches bool
	}{
		{"mkcert-rootCA.crt", encode(ca), true},
		{"different.crt", encode(other), false},
		{"bundle.crt", append(encode(ca), encode(other)...), false},
		{"malformed.crt", []byte("invalid"), false},
	} {
		path := filepath.Join(dir, fixture.name)
		if err := os.WriteFile(path, fixture.data, 0644); err != nil {
			t.Fatal(err)
		}
		if exists, matches, err := linuxAnchor(path, fingerprint(ca)); err != nil || !exists || matches != fixture.matches {
			t.Fatalf("%s: exists=%v matches=%v error=%v", path, exists, matches, err)
		}
	}
	link := filepath.Join(dir, "link.crt")
	if err := os.Symlink(filepath.Join(dir, "mkcert-rootCA.crt"), link); err != nil {
		t.Fatal(err)
	}
	if exists, matches, err := linuxAnchor(link, fingerprint(ca)); err != nil || !exists || matches {
		t.Fatalf("symbolic links are not managed anchors: %v %v %v", exists, matches, err)
	}
}
