package releasecheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Set MKCERT_RELEASE_DIR and MKCERT_RELEASE_VERSION to exercise a release asset.
// MKCERT_TEST_DISPOSABLE_TRUST=1 enables OS store tests in disposable runners.
func TestReleaseArtifact(t *testing.T) {
	dir := os.Getenv("MKCERT_RELEASE_DIR")
	if dir == "" {
		t.Skip("set MKCERT_RELEASE_DIR to test a built release")
	}
	version := os.Getenv("MKCERT_RELEASE_VERSION")
	if version == "" {
		t.Fatal("set MKCERT_RELEASE_VERSION")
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
	if runtime.GOOS != "windows" {
		// Uploading the release files as a workflow artifact strips executable bits.
		if err := os.Chmod(asset, 0755); err != nil {
			t.Fatal(err)
		}
	}

	workdir := t.TempDir()
	caroot := filepath.Join(workdir, "ca")
	run := func(root, stores string, args ...string) []byte {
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
		if err != nil {
			t.Fatalf("mkcert %v: %v: %s", args, err, &stderr)
		}
		return result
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
	for i, args := range [][]string{{"-plan"}, {}, {}} {
		var project struct {
			SchemaVersion int `json:"schema_version"`
			Entries       []struct{ ID, Action string }
		}
		decode(run(caroot, "none", append([]string{"-config", config, "-json"}, args...)...), &project)
		apiAction := "create"
		if i == 2 {
			apiAction = "reuse"
		}
		if project.SchemaVersion != 1 || len(project.Entries) != 2 ||
			project.Entries[0].ID != "web" || project.Entries[0].Action != "reuse" ||
			project.Entries[1].ID != "api" || project.Entries[1].Action != apiAction {
			t.Fatalf("unexpected project result: %+v", project)
		}
		apiPath := filepath.Join(workdir, "api.pem")
		if i == 0 {
			if _, err := os.Stat(apiPath); !os.IsNotExist(err) {
				t.Fatalf("project plan changed output: %v", err)
			}
		} else if _, err := tls.LoadX509KeyPair(apiPath, filepath.Join(workdir, "api-key.pem")); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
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

	registerCleanup := func(root string) {
		t.Helper()
		if runtime.GOOS == "darwin" {
			block, _ := pem.Decode(readReleaseFile(t, filepath.Join(root, "rootCA.pem")))
			if block == nil {
				t.Fatal("could not decode the disposable CA")
			}
			fingerprint := fmt.Sprintf("%X", sha256.Sum256(block.Bytes))
			t.Cleanup(func() {
				// The runner is disposable. Delete only the test CA's keychain item.
				macCommand(t, false, "delete-certificate", "-Z", fingerprint, "/Library/Keychains/System.keychain")
			})
		}
		// Uninstall before deleting the macOS certificate item.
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
	registerCleanup(other)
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
