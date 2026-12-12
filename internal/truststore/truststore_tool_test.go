//go:build linux || darwin

package truststore

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/testutil"
)

func TestOptionalTrustTargetsPreserveConflictingAliases(t *testing.T) {
	ca, err := x509.ParseCertificate(testutil.TrustCA(t, "expected CA"))
	if err != nil {
		t.Fatal(err)
	}
	other := testutil.TrustCA(t, "other CA with the same serial")
	m := &Authority{Certificate: ca}
	for _, store := range []string{"nss", "java"} {
		t.Run(store, func(t *testing.T) {
			dir := t.TempDir()
			entryFile, changes := filepath.Join(dir, "entry"), filepath.Join(dir, "changes")
			t.Setenv("MKCERT_TEST_TRUST_ENTRY", entryFile)
			t.Setenv("MKCERT_TEST_TRUST_CHANGES", changes)
			t.Setenv("MKCERT_TEST_TRUST_ALIAS", m.caUniqueName())

			tool := filepath.Join(dir, "certutil")
			removeCommand := "-D"
			if store == "java" {
				t.Setenv("JAVA_HOME", dir)
				tool = filepath.Join(dir, "bin", "keytool")
				if err := os.MkdirAll(filepath.Dir(tool), 0700); err != nil {
					t.Fatal(err)
				}
				cacerts := filepath.Join(dir, "lib", "security", "cacerts")
				if err := os.MkdirAll(filepath.Dir(cacerts), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cacerts, nil, 0600); err != nil {
					t.Fatal(err)
				}
				removeCommand = "-delete"
			}
			if err := os.WriteFile(tool, []byte(aliasFixtureTool), 0700); err != nil {
				t.Fatal(err)
			}
			var target Target
			if store == "java" {
				target = m.javaTarget()
			} else {
				target = m.nssTarget(tool, "sql:"+dir)
			}

			writeEntry := func(der []byte) []byte {
				t.Helper()
				data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
				if store == "java" {
					header := fmt.Sprintf("Alias name: %s\nEntry type: trustedCertEntry\n", m.caUniqueName())
					data = append([]byte(header), data...)
				}
				if err := os.WriteFile(entryFile, data, 0600); err != nil {
					t.Fatal(err)
				}
				return data
			}

			conflicting := writeEntry(other)
			result := target.Apply(Check, true)
			if result.State != "not_registered" || result.Registered == nil || *result.Registered ||
				result.Trusted == nil || *result.Trusted || result.Detail == "" {
				t.Fatalf("same alias with a different CA: %+v", result)
			}
			if result := target.Apply(Install, true); result.State != "error" {
				t.Fatalf("expected conflicting alias to block install: %+v", result)
			}
			if result := target.Apply(Uninstall, true); result.State != "already_absent" {
				t.Fatalf("expected uninstall to leave the conflicting entry alone: %+v", result)
			}
			if _, err := os.Stat(changes); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a mutation command was invoked for the conflicting entry: %v", err)
			}
			if !bytes.Equal(conflicting, testutil.ReadFile(t, entryFile)) {
				t.Fatal("the conflicting entry changed")
			}

			writeEntry(ca.Raw)
			if result := target.Apply(Uninstall, true); result.State != "removed" {
				t.Fatalf("expected the matching entry to be removed: %+v", result)
			}
			if log := string(testutil.ReadFile(t, changes)); log != removeCommand+"\n" {
				t.Fatalf("matching entry mutation commands = %q, want only %q", log, removeCommand)
			}
		})
	}
}

const aliasFixtureTool = `#!/bin/sh
set -eu
operation=$1
case "$operation" in
	-L)
		if [ -f "$MKCERT_TEST_TRUST_ENTRY" ]; then
			cat "$MKCERT_TEST_TRUST_ENTRY"
		else
			echo SEC_ERROR_UNKNOWN_CERT >&2
			exit 1
		fi
		;;
	-V)
		;;
	-list)
		echo 'Keystore type: PKCS12'
		if [ -f "$MKCERT_TEST_TRUST_ENTRY" ]; then
			cat "$MKCERT_TEST_TRUST_ENTRY"
		fi
		;;
	-M|-A|-importcert)
		echo "$operation" >> "$MKCERT_TEST_TRUST_CHANGES"
		;;
	-D|-delete)
		echo "$operation" >> "$MKCERT_TEST_TRUST_CHANGES"
		for arg do
			if [ "$arg" = "$MKCERT_TEST_TRUST_ALIAS" ]; then
				rm -- "$MKCERT_TEST_TRUST_ENTRY"
				exit
			fi
		done
		echo 'missing alias for removal' >&2
		exit 1
		;;
	*)
		echo "unexpected command: $operation" >&2
		exit 1
		;;
esac
`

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
