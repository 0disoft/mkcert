package app

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/testutil"
)

func TestVerifyProjectWithPinnedPublicCA(t *testing.T) {
	dir, issuerDir := setupIssuance(t)
	old, oldFile := newTestPublicCA(t)
	private := filepath.Join(dir, "not-mounted")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	name := "web.dev.test"
	issue := func(root, namePrefix string) (string, tls.Certificate) {
		t.Helper()
		t.Setenv("CAROOT", root)
		certFile := filepath.Join(dir, namePrefix+".pem")
		keyFile := filepath.Join(private, namePrefix+"-key.pem")
		if _, err := runProjectCLI("-ecdsa", "-cert-file", certFile, "-key-file", keyFile, name); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		return certFile, pair
	}
	currentFile, current := issue(issuerDir, "app")
	_, otherLeaf := issue(issuerDir, "other")
	_, oldLeaf := issue(filepath.Dir(oldFile), "old")
	issuer := readCertificate(t, filepath.Join(issuerDir, rootName))
	currentSHA := certificate.Fingerprint(issuer.Raw)

	// The active root is second in this bundle. Only its fingerprint selects it.
	bundle := filepath.Join(dir, "roots.pem")
	publicPEM := append(testutil.ReadFile(t, oldFile), testutil.ReadFile(t, filepath.Join(issuerDir, rootName))...)
	if err := os.WriteFile(bundle, publicPEM, 0644); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{"app", "other", "old"} {
		if err := os.Remove(filepath.Join(private, base+"-key.pem")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(private, fileio.EnsureLockName)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Remove(private); err != nil {
		t.Fatal(err)
	}
	// A local mode lookup would fail if it consulted this CAROOT.
	t.Setenv("CAROOT", bundle)
	t.Setenv("TRUST_STORES", "invalid-for-a-verifier")

	listen := func(pair tls.Certificate) string {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("verification sent an HTTP request")
		}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server.Listener.Addr().String()
	}
	path := filepath.Join(dir, "project.json")
	config := projectConfig{SchemaVersion: 2, Entries: []projectEntry{
		{ID: "app", Names: []string{name}, CertFile: filepath.Base(currentFile), KeyFile: "not-mounted/app-key.pem",
			Endpoints: projectEndpointList{
				{Address: listen(current), ServerName: &name},
				{Address: listen(oldLeaf), ServerName: &name},
				{Address: listen(otherLeaf), ServerName: &name},
			},
		},
		{ID: "unmounted", Names: []string{name}, CertFile: "not-mounted/remote.pem", KeyFile: "not-mounted/remote-key.pem"},
	}}
	writeTestProject(t, path, config)
	args := []string{"-verify-project", "-config", path, "-entry", "app", "-json", "-ca-bundle", bundle, "-sha256", strings.ToUpper(currentSHA)}
	raw, runErr := runProjectCLI(args...)
	var report projectTLSReport
	if err := json.Unmarshal(raw, &report); err != nil || runErr == nil || report.ExpectedCA != currentSHA ||
		report.ReasonCode != "verification_failed" || len(report.Results) != 3 {
		t.Fatalf("unexpected public-only report: %s (%v, %v)", raw, err, runErr)
	}
	for i, reason := range []string{"ready", "chain_untrusted", "certificate_mismatch"} {
		if result := report.Results[i]; result.ReasonCode != reason || result.ProjectSHA256 != certificate.Fingerprint(current.Certificate[0]) {
			t.Errorf("result %d: %+v, wanted %q", i, result, reason)
		}
	}
	config.Entries[0].Endpoints = config.Entries[0].Endpoints[:1]
	writeTestProject(t, path, config)
	raw, runErr = runProjectCLI(args...)
	if err := json.Unmarshal(raw, &report); err != nil || runErr != nil || report.Status != "verified" ||
		len(report.Results) != 1 || report.Results[0].ReasonCode != "ready" {
		t.Fatalf("could not verify with just the selected public files: %s (%v, %v)", raw, err, runErr)
	}
	if _, err := os.Lstat(private); !os.IsNotExist(err) || !bytes.Equal(publicPEM, testutil.ReadFile(t, bundle)) {
		t.Fatalf("verification changed the mounted artifacts: private directory error %v", err)
	}
	if certificate.Fingerprint(old.Raw) == report.ExpectedCA {
		t.Fatal("verification selected the first instead of the pinned root")
	}
}

func TestVerifyProjectRejectsInvalidCABundleBeforeTLS(t *testing.T) {
	dir, _ := setupIssuance(t)
	ca, certFile := newTestPublicCA(t)
	cert := testutil.ReadFile(t, certFile)
	key := testutil.ReadFile(t, filepath.Join(filepath.Dir(certFile), rootKeyName))
	bundle := filepath.Join(dir, "roots.pem")
	for _, tc := range []struct {
		name string
		pem  []byte
		sha  string
		want string
	}{
		{"duplicate", bytes.Repeat(cert, 2), certificate.Fingerprint(ca.Raw), "duplicate CA certificate"},
		{"private key", append(bytes.Clone(cert), key...), certificate.Fingerprint(ca.Raw), "must contain one or two public PEM CA certificates"},
		{"too many", bytes.Repeat(cert, 3), certificate.Fingerprint(ca.Raw), "must contain one or two public PEM CA certificates"},
		{"unmatched pin", cert, strings.Repeat("f", 64), "pinned public CA fingerprint"},
		{"invalid pin", cert, "abc", "64 hexadecimal digits"},
		{"trailing junk", append(bytes.Clone(cert), 'x'), certificate.Fingerprint(ca.Raw), "must contain one or two public PEM CA certificates"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(bundle, tc.pem, 0600); err != nil {
				t.Fatal(err)
			}
			raw, err := runProjectCLI("-verify-project", "-config", filepath.Join(dir, "unused.json"), "-json", "-ca-bundle", bundle, "-sha256", tc.sha)
			var report projectTLSReport
			if err == nil || json.Unmarshal(raw, &report) != nil || report.ReasonCode != "ca_unavailable" ||
				len(report.Results) != 0 || !strings.Contains(report.Detail, tc.want) {
				t.Fatalf("unexpected invalid bundle report: %s (%v)", raw, err)
			}
		})
	}
}
