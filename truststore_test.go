package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testTrustCA(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestTrustCommandDeadline(t *testing.T) {
	const fixtureEnv = "MKCERT_TEST_SLOW_TRUST_TOOL"
	if os.Getenv(fixtureEnv) == "1" {
		time.Sleep(5 * time.Second)
		return
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fixtureEnv, "1")
	if _, err := runTrustCommand(500*time.Millisecond, nil, executable, "-test.run=^TestTrustCommandDeadline$"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a command deadline error, got %v", err)
	}
}

func TestTrustStatusDoesNotCreateOrLoadPrivateKey(t *testing.T) {
	caroot := filepath.Join(t.TempDir(), "ca")
	m := &mkcert{CAROOT: caroot}
	var output bytes.Buffer
	read := func() (statusReport, error) {
		t.Helper()
		output.Reset()
		err := m.status(&output, trustSelection{}, true)
		var report statusReport
		if err := json.Unmarshal(output.Bytes(), &report); err != nil {
			t.Fatalf("invalid JSON: %s: %v", &output, err)
		}
		return report, err
	}
	if report, err := read(); err != nil || report.SchemaVersion != 1 || report.CA.Present || report.Stores == nil {
		t.Fatalf("empty status: %#v, %v", report, err)
	}
	if _, err := os.Stat(caroot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status wrote CA state: %v", err)
	}
	if err := os.Mkdir(caroot, 0700); err != nil {
		t.Fatal(err)
	}
	ca := testTrustCA(t, "Status CA")
	if err := os.WriteFile(filepath.Join(caroot, rootName), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caroot, rootKeyName), []byte("malformed private key"), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := read()
	if err != nil || !report.CA.Present || report.CA.FingerprintSHA256 != fingerprint(ca) || report.CA.NotAfter == nil {
		t.Fatalf("public-only status: %#v, %v", report, err)
	}
	if err := os.WriteFile(filepath.Join(caroot, rootName), []byte("malformed CA"), 0644); err != nil {
		t.Fatal(err)
	}
	if report, err := read(); err == nil || !report.CA.Present || report.CA.Error == "" {
		t.Fatalf("corrupt CA did not generate a JSON diagnostic: %#v, %v", report, err)
	}
}

type closedStatusWriter struct{}

func (closedStatusWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func TestTextStatusReportsWriteFailure(t *testing.T) {
	t.Setenv("CAROOT", filepath.Join(t.TempDir(), "ca"))
	t.Setenv("TRUST_STORES", "none")
	if err := (&mkcert{}).execute(commandStatus, nil, closedStatusWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected a status write error, got %v", err)
	}
}

func TestParseTrustStoresAndRejectTypoBeforeCreatingCA(t *testing.T) {
	stores, err := parseTrustStores(" java, nss, java ")
	if err != nil || len(stores) != 2 || !stores["java"] || !stores["nss"] {
		t.Fatalf("selection = %v, %v", stores, err)
	}
	stores, err = parseTrustStores(" none ")
	if err != nil || len(stores) != 0 {
		t.Fatalf("selection = %v, %v", stores, err)
	}
	caroot := filepath.Join(t.TempDir(), "ca")
	t.Setenv("CAROOT", caroot)
	t.Setenv("TRUST_STORES", "system, nssTypo")
	if err := (&mkcert{installMode: true}).run(commandInstall, nil); err == nil {
		t.Fatal("accepted incorrect trust store name")
	}
	if _, err := os.Stat(caroot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid selection wrote CA state: %v", err)
	}
}

func TestReadOnlyTrustChecksOverlapAndKeepOrder(t *testing.T) {
	secondInspected := make(chan struct{})
	stop := make(chan struct{})
	defer close(stop)
	targets := []trustTarget{
		{store: "first", inspect: func() (trustState, error) {
			select {
			case <-secondInspected:
			case <-stop:
			}
			return trustState{registered: true, trusted: true}, nil
		}},
		{store: "second", inspect: func() (trustState, error) {
			close(secondInspected)
			return trustState{}, nil
		}},
	}
	done := make(chan []trustResult, 1)
	go func() { done <- inspectTrustTargets(targets, true) }()

	select {
	case results := <-done:
		if len(results) != 2 || results[0].Store != "first" || results[0].State != "trusted" ||
			results[1].Store != "second" || results[1].State != "not_registered" {
			t.Fatalf("unexpected inspection results: %+v", results)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second read-only check could not run while the first waited")
	}
}

func TestTrustResultVerificationAndIdempotency(t *testing.T) {
	var state trustState
	var installs, removes, checks int
	target := trustTarget{
		store: "nss",
		inspect: func() (trustState, error) {
			checks++
			return state, nil
		},
		install: func() error {
			installs++
			state.registered = true
			return nil
		},
		remove: func() error {
			removes++
			state.registered = false
			state.trusted = false
			return nil
		},
	}
	if result := target.apply(checkTrust, false); result.State != "no_ca" || checks != 0 {
		t.Fatalf("status without CA: %#v, checks %d", result, checks)
	}
	failed := target.apply(installTrust, true)
	if failed.State != "error" || failed.Registered == nil || !*failed.Registered || failed.Trusted == nil || *failed.Trusted {
		t.Fatalf("unverified install: %#v", failed)
	}
	if result := target.apply(checkTrust, true); result.State != "registered" {
		t.Fatalf("registered CA should have a distinct status: %#v", result)
	}
	state.trusted = true
	if result := target.apply(installTrust, true); result.State != "already_trusted" || installs != 1 {
		t.Fatalf("reinstalled already trusted target: %#v, installs %d", result, installs)
	}
	if result := target.apply(uninstallTrust, true); result.State != "removed" {
		t.Fatalf("remove installed entry: %#v", result)
	}
	skipped := target.apply(uninstallTrust, true)
	if skipped.State != "already_absent" || removes != 1 {
		t.Fatalf("repeated removal: %#v, removes %d", skipped, removes)
	}
	if err := trustFailures([]trustResult{failed, skipped}); err == nil {
		t.Fatal("partial failure returned success")
	}
}

func TestJavaEntriesDistinguishManagedAliasAndKeyEntries(t *testing.T) {
	ca := testTrustCA(t, "managed")
	other := testTrustCA(t, "other")
	entry := func(name, entryType string, cert []byte) string {
		return fmt.Sprintf("Alias name: %s\nEntry type: %s\n%s\n", name, entryType,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	}
	parse := func(text string) javaEntries {
		t.Helper()
		entries, err := readJavaEntries([]byte("Keystore type: PKCS12\n"+text), "mkcert CA", fingerprint(ca))
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
	if entries := parse(entry("mkcert ca", "trustedCertEntry", ca)); !entries.managed || !entries.trusted || !entries.occupied {
		t.Fatalf("managed alias: %#v", entries)
	}
	if entries := parse(entry("mkcert ca", "trustedCertEntry", other) + entry("another name", "trustedCertEntry", ca)); entries.managed || !entries.trusted || !entries.occupied {
		t.Fatalf("different CA at the managed alias: %#v", entries)
	}
	if entries := parse(entry("mkcert ca", "PrivateKeyEntry", ca)); entries.managed || entries.trusted || !entries.occupied {
		t.Fatalf("private-key entry: %#v", entries)
	}
}
