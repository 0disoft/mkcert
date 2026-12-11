package releasecheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func releaseAsset(t *testing.T, dir, version string) string {
	t.Helper()
	if dir == "" || version == "" {
		t.Fatal("set MKCERT_RELEASE_DIR and MKCERT_RELEASE_VERSION")
	}
	name := "mkcert-" + version + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	asset, err := filepath.Abs(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	binary := readReleaseFile(t, asset)
	sum := fmt.Sprintf("%x", sha256.Sum256(binary))
	manifest := string(readReleaseFile(t, filepath.Join(dir, "SHA256SUMS")))
	matches := 0
	for _, line := range strings.Split(manifest, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == sum && fields[1] == name {
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("checksum missing, duplicated or incorrect for %s", name)
	}
	t.Logf("release commit=%s asset=%s sha256=%s", os.Getenv("GITHUB_SHA"), name, sum)
	if runtime.GOOS != "windows" {
		// Uploading the release files as a workflow artifact strips executable bits.
		if err := os.Chmod(asset, 0755); err != nil {
			t.Fatal(err)
		}
	}
	return asset
}

// Set MKCERT_RELEASE_DIR and MKCERT_RELEASE_VERSION to exercise a release asset.
// MKCERT_TEST_DISPOSABLE_TRUST=1 enables OS store tests in disposable runners.
// MKCERT_TEST_JAVA_TRUST=1 uses the disposable keystore under JAVA_HOME.
func TestReleaseArtifact(t *testing.T) {
	dir := os.Getenv("MKCERT_RELEASE_DIR")
	if dir == "" {
		t.Skip("set MKCERT_RELEASE_DIR to test a built release")
	}
	version := os.Getenv("MKCERT_RELEASE_VERSION")
	asset := releaseAsset(t, dir, version)
	workdir := t.TempDir()
	caroot := filepath.Join(workdir, "ca")
	runExit := func(wantExit int, root, stores string, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, asset, args...)
		cmd.Dir = workdir
		userData := filepath.Join(workdir, "user-data")
		cmd.Env = append(os.Environ(), "CAROOT="+root, "TRUST_STORES="+stores, "LocalAppData="+userData, "XDG_DATA_HOME="+userData)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		result, err := cmd.Output()
		code := 0
		var exit *exec.ExitError
		if err != nil {
			if ctx.Err() != nil || !errors.As(err, &exit) {
				t.Fatalf("mkcert %v (CAROOT=%s, TRUST_STORES=%s): %v: %s", args, root, stores, err, &stderr)
			}
			code = exit.ExitCode()
		}
		if code != wantExit {
			t.Fatalf("mkcert %v exited %d, want %d: %s\n%s", args, code, wantExit, &stderr, result)
		}
		return result
	}
	run := func(root, stores string, args ...string) []byte {
		t.Helper()
		return runExit(0, root, stores, args...)
	}

	if got := strings.TrimSpace(string(run(caroot, "none", "-version"))); got != version {
		t.Fatalf("version = %q, want %q", got, version)
	}
	var report struct {
		SchemaVersion int `json:"schema_version"`
		CA            struct {
			Present bool   `json:"present"`
			Reason  string `json:"reason_code"`
		}
		Stores []json.RawMessage
	}
	decode := func(raw []byte, dst any) {
		t.Helper()
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("invalid JSON %q: %v", raw, err)
		}
	}
	decode(run(caroot, "none", "-status", "-json"), &report)
	if report.SchemaVersion != 1 || report.CA.Present || report.CA.Reason != "" || report.Stores == nil || len(report.Stores) != 0 {
		t.Fatalf("unexpected status: %+v", report)
	}
	decode(run(caroot, "none", "-diagnose", "-json"), &report)
	if report.SchemaVersion != 1 || report.CA.Present || report.CA.Reason != "ca_missing" {
		t.Fatalf("unexpected diagnosis: %+v", report)
	}
	var plan struct {
		SchemaVersion int `json:"schema_version"`
		Action        string
		Reason        string `json:"reason_code"`
	}
	decode(run(caroot, "none", "-plan", "-json", "-ecdsa", "localhost"), &plan)
	if plan.SchemaVersion != 1 || plan.Action != "create" || plan.Reason != "pair_missing" {
		t.Fatalf("unexpected issuance plan: %+v", plan)
	}
	if _, err := os.Stat(caroot); !os.IsNotExist(err) {
		t.Fatalf("read-only command changed CAROOT: %v", err)
	}

	certFile, keyFile := filepath.Join(workdir, "localhost.pem"), filepath.Join(workdir, "localhost-key.pem")
	for _, expected := range []string{"created", "reused"} {
		var outcome struct{ Action string }
		decode(run(caroot, "none", "-ensure", "-json", "-ecdsa", "localhost"), &outcome)
		if outcome.Action != expected {
			t.Fatalf("ensure action = %q, want %q", outcome.Action, expected)
		}
	}
	config := filepath.Join(workdir, "mkcert.json")
	if err := os.WriteFile(config, []byte(`{"schema_version":1,"entries":[
		{"id":"web","names":["localhost"],"ecdsa":true,"cert_file":"localhost.pem","key_file":"localhost-key.pem"},
		{"id":"api","names":["api.test"],"ecdsa":true,"cert_file":"api.pem","key_file":"api-key.pem"}
	]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var diagnosis struct {
		SchemaVersion int `json:"schema_version"`
		Status        string
		Trust         struct {
			CA struct {
				ReasonCode string `json:"reason_code"`
			}
		}
		Entries []struct{ ID, Action string }
		TLS     json.RawMessage
	}
	// The released binary reports the valid web pair and the unissued API
	// pair together. Diagnostic findings do not change the process exit code.
	decode(run(caroot, "none", "-diagnose", "-config", config, "-json"), &diagnosis)
	if diagnosis.SchemaVersion != 1 || diagnosis.Status != "action_required" || diagnosis.Trust.CA.ReasonCode != "ready" || len(diagnosis.TLS) != 0 ||
		len(diagnosis.Entries) != 2 || diagnosis.Entries[0].ID != "web" || diagnosis.Entries[0].Action != "reuse" ||
		diagnosis.Entries[1].ID != "api" || diagnosis.Entries[1].Action != "create" {
		t.Fatalf("unexpected project diagnosis: %+v", diagnosis)
	}
	for _, tc := range []struct {
		flags              []string
		wantExit           int
		mode, action       string
		includeWeb, exists bool
	}{
		{[]string{"-plan"}, 0, "plan", "create", true, false},
		{[]string{"-check"}, 3, "check", "create", true, false},
		{[]string{"-entry", "api"}, 0, "apply", "create", false, true},
		{[]string{"-check"}, 0, "check", "reuse", true, true},
		{nil, 0, "apply", "reuse", true, true},
	} {
		var project struct {
			SchemaVersion int `json:"schema_version"`
			Mode          string
			Entries       []struct{ ID, Action string }
		}
		raw := runExit(tc.wantExit, caroot, "none", append([]string{"-config", config, "-json"}, tc.flags...)...)
		decode(raw, &project)
		apiIndex := 0
		if tc.includeWeb {
			apiIndex = 1
			if len(project.Entries) == 0 || project.Entries[0].ID != "web" || project.Entries[0].Action != "reuse" {
				t.Fatalf("unexpected web entry: %s", raw)
			}
		}
		if project.SchemaVersion != 1 || project.Mode != tc.mode || len(project.Entries) != apiIndex+1 ||
			project.Entries[apiIndex].ID != "api" || project.Entries[apiIndex].Action != tc.action {
			t.Fatalf("unexpected project result: %s", raw)
		}
		apiPath := filepath.Join(workdir, "api.pem")
		if !tc.exists {
			if _, err := os.Stat(apiPath); !os.IsNotExist(err) {
				t.Fatalf("read-only project command changed output: %v", err)
			}
		} else if _, err := tls.LoadX509KeyPair(apiPath, filepath.Join(workdir, "api-key.pem")); err != nil {
			t.Fatal(err)
		}
	}
	runExit(1, caroot, "none", "-check", "-config", config, "-entry", "missing")
	runExit(2, caroot, "none", "-check", "-config", config, "-entry")
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		entry, status, reason string
		exit                  int
	}{{"web", "verified", "ready", 0}, {"api", "failed", "certificate_mismatch", 1}} {
		var result struct {
			Status     string
			ReasonCode string `json:"reason_code"`
			ProjectID  string `json:"project_id"`
		}
		decode(runExit(tc.exit, caroot, "none", "-verify-tls", net.JoinHostPort("localhost", port),
			"-config", config, "-entry", tc.entry, "-json"), &result)
		if result.Status != tc.status || result.ReasonCode != tc.reason || result.ProjectID != tc.entry {
			t.Fatalf("unexpected TLS verification result: %+v", result)
		}
	}
	runExit(2, caroot, "none", "-verify-project", "-timeout", "not-a-duration")
	runExit(1, caroot, "none", "-verify-project", "-json")
	runExit(1, caroot, "none", "-verify-project", "-config", config, "-json")
	verifyConfig := filepath.Join(workdir, "verify-project.json")
	address := server.Listener.Addr().String()
	verifyData := fmt.Sprintf(`{"schema_version":2,"entries":[
		{"id":"web","names":["localhost"],"ecdsa":true,"cert_file":"localhost.pem","key_file":"localhost-key.pem",
		 "endpoints":[{"address":%q,"server_name":"localhost"}]},
		{"id":"api","names":["api.test"],"ecdsa":true,"cert_file":"api.pem","key_file":"api-key.pem",
		 "endpoints":[{"address":%q,"server_name":"localhost"}]}
	]}`, address, address)
	if err := os.WriteFile(verifyConfig, []byte(verifyData), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags       []string
		reason      string
		exit, count int
	}{{nil, "verification_failed", 1, 2}, {[]string{"-entry", "web"}, "ready", 0, 1}} {
		var batch struct {
			SchemaVersion int    `json:"schema_version"`
			ReasonCode    string `json:"reason_code"`
			Results       []struct {
				ProjectID  string `json:"project_id"`
				ReasonCode string `json:"reason_code"`
				ServerName string `json:"server_name"`
			}
		}
		raw := runExit(tc.exit, caroot, "none", append([]string{"-verify-project", "-config", verifyConfig, "-json"}, tc.flags...)...)
		decode(raw, &batch)
		if batch.SchemaVersion != 1 || batch.ReasonCode != tc.reason || len(batch.Results) != tc.count ||
			batch.Results[0].ProjectID != "web" || batch.Results[0].ReasonCode != "ready" || batch.Results[0].ServerName != "localhost" ||
			(tc.count == 2 && (batch.Results[1].ProjectID != "api" || batch.Results[1].ReasonCode != "certificate_mismatch")) {
			t.Fatalf("unexpected batch TLS report: %s", raw)
		}
	}
	rootPath := filepath.Join(caroot, "rootCA.pem")
	publicPEM := run(caroot, "none", "-export-ca")
	if !bytes.Equal(publicPEM, readReleaseFile(t, rootPath)) {
		t.Fatal("exported public CA did not match the installed certificate file")
	}
	publicBlock, _ := pem.Decode(publicPEM)
	if publicBlock == nil {
		t.Fatal("could not decode exported CA")
	}
	publicSHA := fmt.Sprintf("%x", sha256.Sum256(publicBlock.Bytes))
	publicBundle := filepath.Join(workdir, "verification-roots.pem")
	if err := os.WriteFile(publicBundle, publicPEM, 0644); err != nil {
		t.Fatal(err)
	}
	unusedCAROOT := filepath.Join(workdir, "verification-unused-ca")
	var portable struct {
		Status     string
		ExpectedCA string `json:"expected_ca_fingerprint_sha256"`
		Results    []struct{ Attempts int }
	}
	decode(run(unusedCAROOT, "unused-by-verification", "-verify-project", "-config", verifyConfig,
		"-entry", "web", "-ca-bundle", publicBundle, "-sha256", publicSHA, "-wait", "-json"), &portable)
	if portable.Status != "verified" || portable.ExpectedCA != publicSHA || len(portable.Results) != 1 || portable.Results[0].Attempts != 1 {
		t.Fatalf("unexpected portable verification result: %+v", portable)
	}
	if _, err := os.Stat(unusedCAROOT); !os.IsNotExist(err) {
		t.Fatalf("portable verification changed CAROOT: %v", err)
	}
	clientFile, clientKey := filepath.Join(workdir, "operator.pem"), filepath.Join(workdir, "operator-key.pem")
	run(caroot, "none", "-ecdsa", "-client", "-cert-file", clientFile, "-key-file", clientKey, "operator.dev.test")
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(publicPEM) {
		t.Fatal("could not load the smoke test client CA")
	}
	mtlsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/ready" || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mtlsServer.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: clientCAs, ClientAuth: tls.RequireAndVerifyClientCert}
	mtlsServer.StartTLS()
	t.Cleanup(mtlsServer.Close)
	mtlsConfig := filepath.Join(workdir, "verify-mtls.json")
	mtlsData := fmt.Sprintf(`{"schema_version":3,"entries":[
		{"id":"web","names":["localhost"],"cert_file":"localhost.pem","key_file":"unmounted/localhost-key.pem",
		 "endpoints":[{"address":%q,"server_name":"localhost","client_entry":"operator","health_path":"/ready"}]},
		{"id":"operator","names":["operator.dev.test"],"client":true,"cert_file":"operator.pem","key_file":"operator-key.pem"}
	]}`, mtlsServer.Listener.Addr().String())
	if err := os.WriteFile(mtlsConfig, []byte(mtlsData), 0600); err != nil {
		t.Fatal(err)
	}
	var mtlsReport struct {
		Status  string
		Results []struct {
			Client     string `json:"client_entry"`
			HTTPStatus int    `json:"http_status"`
		}
	}
	decode(run(unusedCAROOT, "unused-by-verification", "-verify-project", "-config", mtlsConfig, "-entry", "web",
		"-ca-bundle", publicBundle, "-sha256", publicSHA, "-mtls", "-json"), &mtlsReport)
	if mtlsReport.Status != "verified" || len(mtlsReport.Results) != 1 || mtlsReport.Results[0].Client != "operator" ||
		mtlsReport.Results[0].HTTPStatus != http.StatusNoContent {
		t.Fatalf("unexpected mTLS smoke result: %+v", mtlsReport)
	}
	var bundle struct {
		SchemaVersion int    `json:"schema_version"`
		Phase         string `json:"rotation_phase"`
		PEM           string
		Certificates  []struct {
			SHA256 string `json:"fingerprint_sha256"`
			Active bool
		}
	}
	decode(run(caroot, "none", "-export-ca", "-overlap", "-json"), &bundle)
	if bundle.SchemaVersion != 1 || bundle.Phase != "idle" || bundle.PEM != string(publicPEM) ||
		len(bundle.Certificates) != 1 || !bundle.Certificates[0].Active || bundle.Certificates[0].SHA256 != publicSHA {
		t.Fatalf("unexpected CA bundle: %+v", bundle)
	}
	publicFlags := []string{"-trust-ca", rootPath, "-sha256", publicSHA, "-json"}
	var preview struct {
		Action string
		SHA256 string `json:"fingerprint_sha256"`
	}
	decode(run(caroot, "none", append([]string{"-plan"}, publicFlags...)...), &preview)
	if preview.Action != "plan_register" || preview.SHA256 != publicSHA {
		t.Fatalf("unexpected public CA preview: %+v", preview)
	}
	var rotation struct{ Phase string }
	decode(run(caroot, "none", "-rotate-ca", "status", "-json"), &rotation)
	if rotation.Phase != "idle" {
		t.Fatalf("unexpected initial rotation: %+v", rotation)
	}
	if _, err := os.Lstat(filepath.Join(workdir, "user-data")); !os.IsNotExist(err) {
		t.Fatalf("CA preview changed user state: %v", err)
	}
	testManagedRenewalRelease(t, runExit)
	if os.Getenv("MKCERT_TEST_JAVA_TRUST") == "1" {
		if runtime.GOOS == "windows" {
			var status struct {
				Stores []struct {
					Path       string
					Registered *bool
					Trusted    *bool
				}
			}
			decode(run(caroot, "system", "-status", "-json"), &status)
			if len(status.Stores) != 1 || status.Stores[0].Path != `CurrentUser\Root` ||
				status.Stores[0].Registered == nil || *status.Stores[0].Registered ||
				status.Stores[0].Trusted == nil || *status.Stores[0].Trusted {
				t.Fatalf("unexpected Windows trust for a fresh CA: %+v", status)
			}
		}
		t.Cleanup(func() { run(caroot, "java", "-untrust-ca", publicSHA) })
		run(caroot, "java", publicFlags...)
		testNativeRotation(t, workdir, "java", run, nil)
		var status struct{ Stores []struct{ State string } }
		decode(run(caroot, "java", "-plan", "-untrust-ca", publicSHA, "-json"), &status)
		if len(status.Stores) != 1 || status.Stores[0].State != "would_remove" {
			t.Fatalf("rotation changed an unrelated Java trust entry: %+v", status)
		}
	}
	if os.Getenv("MKCERT_TEST_DISPOSABLE_TRUST") != "1" {
		return
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Fatal("use the isolated Linux trust test for the Linux system store")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	verifyLeafTrust := func() {
		t.Helper()
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "localhost"}); err != nil {
			t.Fatalf("system verification of localhost failed: %v", err)
		}
	}

	var macKeychainItems []string
	if runtime.GOOS == "darwin" {
		// Register this first so every trust setting is removed before any
		// certificate is deleted from the shared system keychain.
		t.Cleanup(func() {
			for _, hash := range macKeychainItems {
				macCommand(t, false, "delete-certificate", "-Z", strings.ToUpper(hash), "/Library/Keychains/System.keychain")
			}
		})
	}
	registerCleanup := func(root string) {
		t.Helper()
		if runtime.GOOS == "darwin" {
			macKeychainItems = append(macKeychainItems, releaseCAFingerprint(t, readReleaseFile(t, filepath.Join(root, "rootCA.pem"))))
		}
		t.Cleanup(func() { run(root, "system", "-uninstall") })
	}

	expect := func(root string, registered, trusted bool, reason string) {
		t.Helper()
		var d struct {
			Stores []struct {
				Registered *bool
				Trusted    *bool
				Reason     string `json:"reason_code"`
			}
		}
		decode(run(root, "system", "-diagnose", "-json"), &d)
		if len(d.Stores) != 1 || d.Stores[0].Registered == nil || *d.Stores[0].Registered != registered ||
			d.Stores[0].Trusted == nil || *d.Stores[0].Trusted != trusted || d.Stores[0].Reason != reason {
			t.Fatalf("unexpected OS trust for %s: %+v", root, d)
		}
	}

	other := filepath.Join(workdir, "other-ca")
	run(other, "none", "-ecdsa", "-install")
	if runtime.GOOS == "darwin" && os.Getenv("RUNNER_ENVIRONMENT") == "github-hosted" {
		// The hosted runner can hang when removing its last test trust entry.
		// The VM teardown disposes of this control CA after the preservation checks.
		t.Log("The macOS runner will dispose of the unrelated control CA at teardown")
	} else {
		registerCleanup(other)
	}
	run(other, "system", "-install")
	expect(other, true, true, "ready")

	registerCleanup(caroot)
	run(caroot, "system", "-install")
	expect(caroot, true, true, "ready")
	verifyLeafTrust()
	expectPublic := func(raw []byte, state string, owned bool) {
		t.Helper()
		var report struct {
			Stores []struct {
				State string
				Owned bool
			}
		}
		decode(raw, &report)
		if len(report.Stores) != 1 || report.Stores[0].State != state || report.Stores[0].Owned != owned {
			t.Fatalf("unexpected public CA trust: %s", raw)
		}
	}
	expectPublic(run(caroot, "system", publicFlags...), "trusted", false)
	run(caroot, "system", "-untrust-ca", publicSHA)
	expect(caroot, true, true, "ready")
	run(caroot, "system", "-uninstall")
	run(caroot, "system", "-uninstall")
	expect(caroot, false, false, "not_registered")
	expect(other, true, true, "ready")
	expectPublic(run(caroot, "system", publicFlags...), "installed", true)
	verifyLeafTrust()
	expectPublic(run(caroot, "system", "-untrust-ca", publicSHA, "-json"), "removed", false)
	expect(caroot, false, false, "not_registered")
	expect(other, true, true, "ready")

	if runtime.GOOS == "darwin" {
		// Reproduce the default-only entry created by the old two-step install.
		macCommand(t, true, "add-trusted-cert", "-d", "-k", "/Library/Keychains/System.keychain", rootPath)
		expect(caroot, true, true, "trust_policy_incomplete")
		run(caroot, "system", "-install")
		expect(caroot, true, true, "trust_policy_incomplete")
		run(caroot, "system", "-install", "-repair-macos-trust")
		run(caroot, "system", "-install", "-repair-macos-trust")
		expect(caroot, true, true, "ready")
		verifyLeafTrust()
		expect(other, true, true, "ready")
	}
	var recordKeychainItem func(string)
	if runtime.GOOS == "darwin" {
		recordKeychainItem = func(hash string) { macKeychainItems = append(macKeychainItems, hash) }
	}
	testNativeRotation(t, workdir, "system", run, recordKeychainItem)
	expect(other, true, true, "ready")
}

func testNativeRotation(t *testing.T, workdir, storeName string, run func(string, string, ...string) []byte, recordKeychainItem func(string)) {
	t.Helper()
	type row struct {
		Store       string
		Registered  *bool
		Trusted     *bool
		Ownership   string
		Disposition string
	}
	type rotationStatus struct {
		Phase     string
		LiveTrust []struct {
			Role   string
			State  string
			Stores []row
		} `json:"live_trust"`
		Retirement *struct{ Stores []row }
	}
	for _, managed := range []bool{true, false} {
		old := filepath.Join(workdir, fmt.Sprintf("rotation-%s-old-%t", storeName, managed))
		next := filepath.Join(workdir, fmt.Sprintf("rotation-%s-next-%t", storeName, managed))
		run(old, "none", "-ecdsa", "-install")
		oldPEM := readReleaseFile(t, filepath.Join(old, "rootCA.pem"))
		oldSHA := releaseCAFingerprint(t, oldPEM)
		cleanupPublic := func(dir string) {
			publicPEM, err := os.ReadFile(filepath.Join(dir, "rootCA.pem"))
			if os.IsNotExist(err) {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			hash := releaseCAFingerprint(t, publicPEM)
			if recordKeychainItem != nil {
				recordKeychainItem(hash)
			}
			run(dir, storeName, "-untrust-ca", hash)
		}
		t.Cleanup(func() { cleanupPublic(next) })
		t.Cleanup(func() { cleanupPublic(old) })

		ownership, disposition := "owned", "removed"
		if managed {
			run(old, storeName, "-trust-ca", filepath.Join(old, "rootCA.pem"), "-sha256", oldSHA)
		} else {
			ownership, disposition = "unrecorded", "preserved_existing"
			// The original CAROOT will point to the new CA for normal commands.
			// Clean up the unowned fixture through a separate public-only directory.
			fixture := t.TempDir()
			if err := os.WriteFile(filepath.Join(fixture, "rootCA.pem"), oldPEM, 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { run(fixture, storeName, "-uninstall") })
			run(old, storeName, "-install")
		}
		expectTrust := func(phase, owner string, oldRegistered, oldTrusted bool) rotationStatus {
			t.Helper()
			raw := run(old, "none", "-rotate-ca", "status", "-check-trust", "-json")
			var status rotationStatus
			if err := json.Unmarshal(raw, &status); err != nil {
				t.Fatalf("invalid rotation status %s: %v", raw, err)
			}
			if status.Phase != phase || len(status.LiveTrust) != 2 {
				t.Fatalf("unexpected rotation phase or CA count: %s", raw)
			}
			for i, want := range []struct {
				role, owner         string
				registered, trusted bool
			}{{"old", owner, oldRegistered, oldTrusted}, {"next", "owned", true, true}} {
				got := status.LiveTrust[i]
				if got.Role != want.role || got.State != "checked" || len(got.Stores) != 1 {
					t.Fatalf("unexpected trust check: %s", raw)
				}
				store := got.Stores[0]
				if store.Store != storeName || store.Registered == nil || *store.Registered != want.registered ||
					store.Trusted == nil || *store.Trusted != want.trusted || store.Ownership != want.owner {
					t.Fatalf("unexpected store trust: %s", raw)
				}
			}
			return status
		}
		expectIssuer := func(want string) {
			t.Helper()
			if got := releaseCAFingerprint(t, run(old, "none", "-export-ca")); got != want {
				t.Fatalf("active CA = %s, want %s", got, want)
			}
		}
		run(old, storeName, "-rotate-ca", "prepare", "-ecdsa", "-next-caroot", next)
		expectTrust("prepared", ownership, managed || storeName == "system", true)
		expectIssuer(oldSHA)
		nextSHA := releaseCAFingerprint(t, readReleaseFile(t, filepath.Join(next, "rootCA.pem")))
		run(old, storeName, "-rotate-ca", "activate")
		expectIssuer(nextSHA)
		run(old, storeName, "-rotate-ca", "rollback")
		expectIssuer(oldSHA)
		run(old, storeName, "-rotate-ca", "activate")
		run(old, storeName, "-rotate-ca", "retire", "-sha256", oldSHA)
		status := expectTrust("retired", "unrecorded", !managed && storeName == "system", !managed)
		if status.Retirement == nil || len(status.Retirement.Stores) != 1 ||
			status.Retirement.Stores[0].Disposition != disposition {
			t.Fatalf("unexpected retirement record: %+v", status.Retirement)
		}
		run(old, storeName, "-rotate-ca", "retire", "-sha256", oldSHA)
		expectIssuer(nextSHA)
		t.Logf("%s CA rotation passed with managed=%t, old CA outcome=%s", storeName, managed, disposition)
	}
}

func releaseCAFingerprint(t *testing.T, raw []byte) string {
	t.Helper()
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("could not decode the test CA")
	}
	return fmt.Sprintf("%x", sha256.Sum256(block.Bytes))
}

func macCommand(t *testing.T, required bool, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n", "/usr/bin/security"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		if required {
			t.Fatalf("security %v: %v: %s", args, err, out)
		}
		t.Logf("clean up disposable keychain item: %v: %s", err, out)
	}
}

func readReleaseFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
