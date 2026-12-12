package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/testutil"
)

func TestPEMCommandRestoresCertWhenWindowsKeyPublicationFails(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action commandAction
	}{{"ordinary issuance", commandIssue}, {"ensure renewal", commandEnsure}} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := setupIssuance(t)
			cert := filepath.Join(dir, "cert.pem")
			key := filepath.Join(dir, "key.pem")
			m := &mkcert{ecdsa: true, certFile: cert, keyFile: key}
			if err := m.run(commandIssue, []string{"localhost"}); err != nil {
				t.Fatal(err)
			}
			oldCert, oldKey := testutil.ReadFile(t, cert), testutil.ReadFile(t, key)

			keyPath, err := windows.UTF16PtrFromString(key)
			if err != nil {
				t.Fatal(err)
			}
			handle, err := windows.CreateFile(keyPath, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
				nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(handle)

			replacement := &mkcert{ecdsa: true, client: true, certFile: cert, keyFile: key}
			err = replacement.run(tc.action, []string{"localhost"})
			if err == nil || !strings.Contains(err.Error(), "after writing 1 of 2 outputs") {
				t.Fatalf("expected a failure after publishing the certificate: %v", err)
			}
			if !bytes.Equal(testutil.ReadFile(t, cert), oldCert) || !bytes.Equal(testutil.ReadFile(t, key), oldKey) {
				t.Fatal("original PEM pair was not preserved")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".mkcert-") && entry.Name() != fileio.EnsureLockName {
					t.Fatalf("unexpected staged file: %s", entry.Name())
				}
			}
		})
	}
}
