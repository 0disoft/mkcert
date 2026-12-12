package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/truststore"
)

func TestCommandFlagCompatibility(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-status", "-json"}, ""},
		{[]string{"-status", "-json", "-install=false"}, "-status can only be combined with -json"},
		{[]string{"-status", "localhost"}, "-status does not take positional arguments"},
		{[]string{"-export-ca", "-cert-file", "public.pem"}, ""},
		{[]string{"-export-ca", "-status=false"}, "-export-ca only accepts -cert-file, -overlap and -json"},
		{[]string{"-export-ca", "-overlap", "-json"}, ""},
		{[]string{"-overlap", "localhost"}, "-overlap requires -export-ca"},
		{[]string{"-verify-tls", "localhost:443", "-config", "mkcert.json", "-entry", "web"}, ""},
		{[]string{"-verify-tls", "localhost:443", "-config", "mkcert.json"}, "-verify-tls requires -config FILE and one -entry ID to compare the project certificate"},
		{[]string{"-verify-tls", "localhost:443", "-entry", "web"}, "-verify-tls requires -config FILE and one -entry ID to compare the project certificate"},
		{[]string{"-verify-tls", "localhost:443", "-plan"}, "-plan cannot be combined with -verify-tls"},
		{[]string{"-verify-tls", "localhost:443", "-timeout", "0s"}, "-timeout must be positive"},
		{[]string{"-timeout", "1s"}, "-verify-tls requires a host:port"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-entry", "web", "-entry", "api", "-timeout", "3s", "-json"}, ""},
		{[]string{"-verify-project"}, "-verify-project requires -config FILE"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-timeout", "0s"}, "-timeout must be positive"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-entry", ""}, "-entry requires an entry ID"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-verify-tls", "localhost:443"}, "-verify-tls cannot be combined with -verify-project"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-plan"}, "-plan cannot be combined with -verify-project"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-ca-bundle", "roots.pem", "-sha256", "abc"}, ""},
		{[]string{"-verify-project", "-config", "mkcert.json", "-mtls", "-wait"}, ""},
		{[]string{"-verify-tls", "localhost:443", "-wait"}, "-wait requires -verify-project"},
		{[]string{"-config", "mkcert.json", "-mtls"}, "-mtls requires -verify-project or -rotate-ca retire with -config FILE"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-ca-bundle", "roots.pem"}, "-verify-project requires -ca-bundle FILE and -sha256 FINGERPRINT together"},
		{[]string{"-verify-project", "-config", "mkcert.json", "-sha256", "abc"}, "-verify-project requires -ca-bundle FILE and -sha256 FINGERPRINT together"},
		{[]string{"-verify-tls", "localhost:8443", "-ca-bundle", "roots.pem"}, "-ca-bundle requires -verify-project"},
		{[]string{"-rotate-ca", "retire", "-ca-bundle", "roots.pem", "-sha256", "abc"}, "-ca-bundle requires -verify-project"},
		{[]string{"-rotate-ca", "migrate", "-json"}, ""},
		{[]string{"-rotate-ca", "retire", "-sha256", "abc", "-config", "mkcert.json", "-entry", "web", "-timeout", "3s"}, ""},
		{[]string{"-rotate-ca", "retire", "-sha256", "abc", "-config", "mkcert.json", "-mtls"}, ""},
		{[]string{"-rotate-ca", "retire", "-sha256", "abc", "-mtls"}, "retirement TLS verification requires -config FILE"},
		{[]string{"-rotate-ca", "retire", "-sha256", "abc", "-timeout", "3s"}, "retirement TLS verification requires -config FILE"},
		{[]string{"-rotate-ca", "retire", "-sha256", "abc", "-config", "mkcert.json", "-timeout", "0s"}, "-timeout must be positive"},
		{[]string{"-rotate-ca", "activate", "-config", "mkcert.json"}, "-config cannot be combined with this CA management command"},
		{[]string{"-json", "localhost"}, "-json requires -status or -ensure"},
		{[]string{"-ensure", "-json", "localhost"}, ""},
		{[]string{"-ensure", "-version"}, "-ensure is a certificate issuance option"},
		{[]string{"-ensure", "-pkcs12", "localhost"}, "-ensure requires names and separate certificate and key PEM files"},
		{[]string{"-days", "0", "localhost"}, "-days must be between 1 and 823"},
		{[]string{"-install", "-uninstall"}, "you can't set -install and -uninstall at the same time"},
		{[]string{"-csr", "a.csr", "localhost"}, "can't specify extra arguments when using -csr"},
		{[]string{"-diagnose", "-json"}, ""},
		{[]string{"-diagnose", "-install=false"}, "-diagnose can only be combined with -json"},
		{[]string{"-diagnose", "localhost"}, "-diagnose does not take positional arguments"},
		{[]string{"-diagnose", "-config", "mkcert.json", "-live", "-timeout", "3s", "-json"}, ""},
		{[]string{"-diagnose", "-config", "mkcert.json", "-timeout", "3s"}, "-timeout requires -live with -diagnose -config"},
		{[]string{"-diagnose", "-config", "mkcert.json", "-live", "-timeout", "0s"}, "-timeout must be positive"},
		{[]string{"-diagnose", "-config", "mkcert.json", "-install"}, "-install cannot be combined with -diagnose -config"},
		{[]string{"-diagnose", "-live"}, "-live requires -diagnose -config FILE"},
		{[]string{"-config", "mkcert.json", "-live"}, "-live requires -diagnose -config FILE"},
		{[]string{"-plan", "-json", "localhost"}, ""},
		{[]string{"-plan", "-install", "localhost"}, "-plan only accepts separate PEM certificate options"},
		{[]string{"-plan"}, "-plan requires names and separate certificate and key PEM files"},
		{[]string{"-config", "mkcert.json", "-plan", "-json"}, ""},
		{[]string{"-config", "mkcert.json", "-install"}, "-config only accepts -plan, -check, -entry and -json"},
		{[]string{"-config", "mkcert.json", "localhost"}, "-config does not take positional arguments"},
		{[]string{"-repair-macos-trust"}, "-repair-macos-trust requires -install without issuance arguments"},
		{[]string{"-install", "-repair-macos-trust", "localhost"}, "-repair-macos-trust requires -install without issuance arguments"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			_, err := parseCommand(tc.args, io.Discard)
			switch {
			case tc.want == "" && err != nil:
				t.Fatal(err)
			case tc.want != "" && (err == nil || err.Error() != tc.want):
				t.Fatalf("validation error = %v, want %q", err, tc.want)
			}
		})
	}
	if runtime.GOOS != "darwin" {
		if _, err := parseCommand([]string{"-install", "-repair-macos-trust"}, io.Discard); err == nil || err.Error() != "-repair-macos-trust is available only on macOS" {
			t.Fatalf("unexpected macOS repair error: %v", err)
		}
	}
	var usage bytes.Buffer
	if command, err := parseCommand([]string{"-h"}, &usage); command != nil || !errors.Is(err, flag.ErrHelp) || !strings.HasPrefix(usage.String(), shortUsage) {
		t.Fatalf("unexpected help response: %v, %s", err, &usage)
	}
}

func TestValidatedCommandAction(t *testing.T) {
	for _, tc := range []struct {
		action commandAction
		args   []string
	}{
		{commandUsage, []string{"-ecdsa"}},
		{commandHelp, []string{"-help", "-version"}},
		{commandVersion, []string{"-version", "-CAROOT"}},
		{commandCAROOT, []string{"-CAROOT"}},
		{commandTrustCA, []string{"-trust-ca", "root.pem", "-sha256", "abc", "-plan"}},
		{commandUntrustCA, []string{"-untrust-ca", "abc", "-plan"}},
		{commandRotationPrepare, []string{"-rotate-ca", "prepare", "-next-caroot", "next"}},
		{commandRotationStatus, []string{"-rotate-ca", "status", "-check-trust"}},
		{commandRotationActivate, []string{"-rotate-ca", "activate"}},
		{commandRotationRollback, []string{"-rotate-ca", "rollback"}},
		{commandRotationRetire, []string{"-rotate-ca", "retire", "-sha256", "abc", "-config", "mkcert.json"}},
		{commandRotationMigrate, []string{"-rotate-ca", "migrate"}},
		{commandVerifyTLS, []string{"-verify-tls", "localhost:443", "-config", "mkcert.json", "-entry", "app"}},
		{commandVerifyProject, []string{"-verify-project", "-config", "mkcert.json"}},
		{commandExportCA, []string{"-export-ca", "-overlap"}},
		{commandPlan, []string{"-plan", "localhost"}},
		{commandProjectApply, []string{"-config", "mkcert.json"}},
		{commandProjectPlan, []string{"-config", "mkcert.json", "-plan"}},
		{commandProjectCheck, []string{"-config", "mkcert.json", "-check"}},
		{commandStatus, []string{"-status", "-json"}},
		{commandDiagnose, []string{"-diagnose", "-json"}},
		{commandProjectDiagnose, []string{"-diagnose", "-config", "mkcert.json", "-entry", "app", "-live"}},
		{commandUninstall, []string{"-uninstall", "localhost"}},
		{commandInstall, []string{"-install"}},
		{commandIssue, []string{"-install", "localhost"}},
		{commandIssue, []string{"-install", "-csr", "leaf.csr"}},
		{commandEnsure, []string{"-install", "-ensure", "localhost"}},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			command, err := parseCommand(tc.args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if command.action != tc.action {
				t.Fatalf("validated action = %d, want %d", command.action, tc.action)
			}
		})
	}
	if runtime.GOOS == "darwin" {
		command, err := parseCommand([]string{"-install", "-repair-macos-trust"}, io.Discard)
		if err != nil || command.action != commandRepairTrust {
			t.Fatalf("macOS repair did not resolve to its trust action: %v", err)
		}
	}
}

func TestDiagnosisDoesNotCreateCAAndKeepsStatusSchema(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	t.Setenv("CAROOT", dir)
	t.Setenv("TRUST_STORES", "java")
	t.Setenv("JAVA_HOME", "")
	var output bytes.Buffer
	for _, flagValue := range []string{"-status", "-diagnose"} {
		command, err := parseCommand([]string{flagValue, "-json"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		output.Reset()
		if err := command.run(&output, io.Discard); err != nil {
			t.Fatal(err)
		}
		var report diagnosisReport
		if err := json.Unmarshal(output.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.SchemaVersion != 1 || report.CA.Present || report.CA.Path != filepath.Join(dir, rootName) ||
			len(report.Stores) != 1 || report.Stores[0].State != "not_applicable" {
			t.Fatalf("unexpected report: %s", &output)
		}
		if flagValue == "-status" {
			want, err := json.MarshalIndent(statusReport{SchemaVersion: 1, CA: caStatus{Path: filepath.Join(dir, rootName)},
				Stores: []truststore.Result{{Store: "java", State: "not_applicable", Detail: "JAVA_HOME is not set"}}}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.TrimSuffix(output.Bytes(), []byte("\n")); !bytes.Equal(got, want) {
				t.Fatalf("status v1 changed:\n%s\nwant:\n%s", got, want)
			}
		} else if report.CA.ReasonCode != truststore.DiagnosisNoCA || report.Stores[0].ReasonCode != truststore.DiagnosisNoJavaHome ||
			report.Stores[0].NextAction == "" {
			t.Fatalf("diagnosis lacks actionable reasons: %s", &output)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only operations changed CAROOT: %v", err)
	}
}

func TestDiagnosisReportsInspectionErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code truststore.DiagnosisCode
	}{
		{&fs.PathError{Op: "open", Path: "trust.db", Err: fs.ErrPermission}, truststore.DiagnosisPermission},
		{context.DeadlineExceeded, truststore.DiagnosisTimeout},
		{errors.New("database unavailable"), truststore.DiagnosisInspectionFailed},
	} {
		target := truststore.Target{Store: "test", Inspect: func() (truststore.State, error) {
			return truststore.State{}, tc.err
		}}
		d := diagnoseStore(target.Apply(truststore.Check, true))
		if d.State != "error" || d.ReasonCode != tc.code || d.NextAction == "" || d.Trusted != nil || d.Registered != nil {
			t.Fatalf("unexpected diagnosis: %+v", d)
		}
	}
}

func TestInstallRechecksPendingPolicy(t *testing.T) {
	var installed bool
	target := truststore.Target{Store: "system", Inspect: func() (truststore.State, error) {
		return truststore.State{Registered: true, Trusted: true, RepairNeeded: !installed}, nil
	}, Install: func() error {
		installed = true
		return nil
	}}
	if result := target.Apply(truststore.Install, true); result.State != "installed" || !installed {
		t.Fatalf("trusted entry with a pending policy was not repaired: %+v", result)
	}
	installed = false
	target.Install = func() error { return nil }
	if result := target.Apply(truststore.Install, true); result.State != "error" {
		t.Fatalf("install acknowledged an unfinished policy: %+v", result)
	}
}
