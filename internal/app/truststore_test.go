package app

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/testutil"
	"filippo.io/mkcert/internal/truststore"
)

func TestTrustStatusDoesNotCreateOrLoadPrivateKey(t *testing.T) {
	caroot := filepath.Join(t.TempDir(), "ca")
	m := &mkcert{CAROOT: caroot}
	var output bytes.Buffer
	read := func() (statusReport, error) {
		t.Helper()
		output.Reset()
		err := m.status(&output, truststore.Selection{}, true)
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
	ca := testutil.TrustCA(t, "Status CA")
	if err := os.WriteFile(filepath.Join(caroot, rootName), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caroot, rootKeyName), []byte("malformed private key"), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := read()
	if err != nil || !report.CA.Present || report.CA.FingerprintSHA256 != certificate.Fingerprint(ca) || report.CA.NotAfter == nil {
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
	stores, err := truststore.ParseStores(" java, nss, java ")
	if err != nil || len(stores) != 2 || !stores["java"] || !stores["nss"] {
		t.Fatalf("selection = %v, %v", stores, err)
	}
	stores, err = truststore.ParseStores(" none ")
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
