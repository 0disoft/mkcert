package truststore

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/testutil"
)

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

func TestReadOnlyTrustChecksOverlapAndKeepOrder(t *testing.T) {
	secondInspected := make(chan struct{})
	stop := make(chan struct{})
	defer close(stop)
	targets := []Target{
		{Store: "first", Inspect: func() (State, error) {
			select {
			case <-secondInspected:
			case <-stop:
			}
			return State{Registered: true, Trusted: true}, nil
		}},
		{Store: "second", Inspect: func() (State, error) {
			close(secondInspected)
			return State{}, nil
		}},
	}
	done := make(chan []Result, 1)
	go func() { done <- InspectTargets(targets, true) }()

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
	var state State
	var installs, removes, checks int
	target := Target{
		Store: "nss",
		Inspect: func() (State, error) {
			checks++
			return state, nil
		},
		Install: func() error {
			installs++
			state.Registered = true
			return nil
		},
		Remove: func() error {
			removes++
			state.Registered = false
			state.Trusted = false
			return nil
		},
	}
	if result := target.Apply(Check, false); result.State != "no_ca" || checks != 0 {
		t.Fatalf("status without CA: %#v, checks %d", result, checks)
	}
	failed := target.Apply(Install, true)
	if failed.State != "error" || failed.Registered == nil || !*failed.Registered || failed.Trusted == nil || *failed.Trusted {
		t.Fatalf("unverified install: %#v", failed)
	}
	if result := target.Apply(Check, true); result.State != "registered" {
		t.Fatalf("registered CA should have a distinct status: %#v", result)
	}
	state.Trusted = true
	if result := target.Apply(Install, true); result.State != "already_trusted" || installs != 1 {
		t.Fatalf("reinstalled already trusted target: %#v, installs %d", result, installs)
	}
	if result := target.Apply(Uninstall, true); result.State != "removed" {
		t.Fatalf("remove installed entry: %#v", result)
	}
	skipped := target.Apply(Uninstall, true)
	if skipped.State != "already_absent" || removes != 1 {
		t.Fatalf("repeated removal: %#v, removes %d", skipped, removes)
	}
	if err := Failures([]Result{failed, skipped}); err == nil {
		t.Fatal("partial failure returned success")
	}
}

func TestJavaEntriesDistinguishManagedAliasAndKeyEntries(t *testing.T) {
	ca := testutil.TrustCA(t, "managed")
	other := testutil.TrustCA(t, "other")
	entry := func(name, entryType string, cert []byte) string {
		return fmt.Sprintf("Alias name: %s\nEntry type: %s\n%s\n", name, entryType,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	}
	parse := func(text string) javaEntries {
		t.Helper()
		entries, err := readJavaEntries([]byte("Keystore type: PKCS12\n"+text), "mkcert CA", certificate.Fingerprint(ca))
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

func TestManagedNSSNicknameListing(t *testing.T) {
	names, err := nssNicknames("\nCertificate Nickname             Trust Attributes\n                                 SSL,S/MIME,JAR/XPI\n\nDevelopment Root  C,,\nSystem Root  CT,C,C\n")
	if err != nil || len(names) != 2 || names[0] != "Development Root" || names[1] != "System Root" {
		t.Fatalf("unexpected NSS names: %v, %v", names, err)
	}
	if _, err := nssNicknames("unexpected output\n"); err == nil {
		t.Fatal("accepted unrecognized NSS listing")
	}
}
