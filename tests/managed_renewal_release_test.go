package releasecheck

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func testManagedRenewalRelease(t *testing.T, runExit func(int, string, string, ...string) []byte) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	root := filepath.Join(dir, "unused-legacy-ca")
	type projectResult struct {
		ID     string `json:"project_id"`
		Status string `json:"status"`
		PlanID string `json:"plan_id"`
	}
	type deployment struct {
		ID string `json:"artifact"`
	}
	type report struct {
		Phase       string
		Reason      string `json:"reason_code"`
		PlanID      string `json:"plan_id"`
		VerifierKey string `json:"verifier_key"`
		Renewal     struct{ Projects []projectResult }
		Authority   struct {
			Pending  string `json:"pending_plan"`
			Projects map[string]struct {
				Deployment *deployment
				Pending    string `json:"pending_plan"`
			}
		}
		Plan struct {
			Deployment deployment `json:"staged_deployment"`
		}
	}
	command := func(want int, args ...string) report {
		t.Helper()
		raw := runExit(want, root, "none", append([]string{"managed"}, args...)...)
		var got report
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("invalid managed report for %v: %v", args, err)
		}
		if (got.Reason == "ok") != (want == 0) {
			t.Fatalf("managed report disagreed with exit status: %+v", got)
		}
		return got
	}
	mk := func(want int, action string, args ...string) report {
		t.Helper()
		return command(want, append([]string{action, "--state", state, "--ca", "dev"}, args...)...)
	}
	var live atomic.Pointer[tls.Certificate]
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if pair := live.Load(); pair != nil {
			return pair, nil
		}
		return nil, fmt.Errorf("no staged certificate")
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	key := filepath.Join(dir, "verifier.key")
	verifier := command(0, "verifier-keygen", "--out", key)
	mk(0, "init", "--ecdsa")
	for _, id := range []string{"beta", "alpha"} {
		project := fmt.Sprintf(`{"schema_version":6,"ca_id":"dev","project_id":%q,"file_target":%q,
			"certificates":[{"id":"web","names":["localhost"],"ecdsa":true}],
			"checks":[{"id":"remote","kind":"external_tls","certificate":"web","address":%q,"server_name":"localhost","verifier_key":%q}]}`,
			id, id+"-files", server.Listener.Addr().String(), verifier.VerifierKey)
		path := filepath.Join(dir, id+".json")
		if err := os.WriteFile(path, []byte(project), 0600); err != nil {
			t.Fatal(err)
		}
		mk(0, "register", "--config", path)
	}
	check := mk(3, "renew", "--all", "--check")
	rows := check.Renewal.Projects
	if check.Reason != "renewal_needed" || check.PlanID != "" || len(rows) != 2 ||
		rows[0].ID != "alpha" || rows[1].ID != "beta" || rows[0].Status != "renewal_needed" || rows[1].Status != "renewal_needed" {
		t.Fatalf("unexpected renewal check: %+v", check)
	}
	wait := mk(4, "renew", "--all", "--apply", "--require-external-tls")
	rows = wait.Renewal.Projects
	if wait.Phase != "awaiting_external" || wait.Reason != "external_verification_required" || wait.PlanID == "" ||
		wait.Authority.Projects["alpha"].Pending != wait.PlanID || len(rows) != 2 || rows[0].Status != "awaiting_external" ||
		rows[0].PlanID != wait.PlanID || rows[1].Status != "not_run" || wait.Authority.Projects["alpha"].Deployment != nil {
		t.Fatalf("batch crossed the approval boundary: %+v", wait)
	}
	if _, err := os.Stat(filepath.Join(dir, "beta-files")); !os.IsNotExist(err) {
		t.Fatalf("the waiting batch published a later project: %v", err)
	}
	if retry := mk(4, "renew", "--all", "--check"); retry.PlanID != wait.PlanID || retry.Authority.Projects["alpha"].Pending != wait.PlanID {
		t.Fatalf("the waiting plan changed across invocations: %+v", retry)
	}

	target := filepath.Join(dir, "alpha-files")
	manifestPath := filepath.Join(target, "deployment.json")
	type fileGeneration struct {
		ID           string `json:"deployment_id"`
		Certificates map[string]struct {
			Cert string `json:"cert_file"`
			Key  string `json:"key_file"`
		}
	}
	type fileManifest struct {
		Phase  string
		Active *fileGeneration
		Staged *fileGeneration
	}
	readManifest := func() fileManifest {
		t.Helper()
		var m fileManifest
		if err := json.Unmarshal(readReleaseFile(t, manifestPath), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	staged := readManifest()
	if staged.Phase != "staged" || staged.Active != nil || staged.Staged == nil ||
		staged.Staged.ID != wait.Plan.Deployment.ID || staged.Staged.ID == "" {
		t.Fatalf("expected a staged file generation: %+v", staged)
	}
	files := staged.Staged.Certificates["web"]
	pair, err := tls.LoadX509KeyPair(filepath.Join(target, files.Cert), filepath.Join(target, files.Key))
	if err != nil {
		t.Fatal(err)
	}
	live.Store(&pair)
	challenge, proof := filepath.Join(dir, "challenge.json"), filepath.Join(dir, "proof.json")
	mk(0, "challenge", "--plan", wait.PlanID, "--project", "alpha", "--check", "remote", "--out", challenge)
	command(0, "attest", "--challenge", challenge, "--key", key, "--out", proof)
	mk(0, "submit", "--plan", wait.PlanID, "--proof", proof)
	done := mk(0, "resume", "--plan", wait.PlanID)
	active := readManifest()
	alpha := done.Authority.Projects["alpha"].Deployment
	if done.Phase != "complete" || done.Authority.Projects["alpha"].Pending != "" || alpha == nil || alpha.ID != staged.Staged.ID ||
		active.Phase != "active" || active.Active == nil || active.Active.ID != alpha.ID || active.Staged != nil {
		t.Fatalf("approval did not publish the staged generation: %+v, %+v", done, active)
	}
	next := mk(4, "renew", "--all", "--apply", "--require-external-tls")
	rows = next.Renewal.Projects
	if len(rows) != 2 || rows[0].Status != "up_to_date" || rows[0].PlanID != "" ||
		rows[1].Status != "awaiting_external" || rows[1].PlanID != next.PlanID || next.PlanID == wait.PlanID {
		t.Fatalf("retry did not continue with the next project: %+v", next)
	}
	reverted := mk(0, "rollback", "--plan", next.PlanID)
	restored := reverted.Authority.Projects["alpha"].Deployment
	if reverted.Phase != "rolled_back" || reverted.Authority.Projects["beta"].Pending != "" ||
		restored == nil || restored.ID != alpha.ID || reverted.Authority.Projects["beta"].Deployment != nil {
		t.Fatalf("rollback changed the approved deployment: %+v", reverted)
	}
	batch := mk(4, "renew", "--all", "--independent", "--apply", "--require-external-tls")
	pending := batch.Authority.Projects["beta"].Pending
	if pending == "" || batch.PlanID != "" || len(batch.Renewal.Projects) != 2 || batch.Renewal.Projects[1].PlanID != pending {
		t.Fatalf("wrong independent batch: %+v", batch)
	}
	if retry := mk(4, "renew", "--all", "--independent", "--resume-ready"); retry.Authority.Projects["beta"].Pending != pending || retry.Authority.Projects["beta"].Deployment != nil {
		t.Fatal("unapproved deployment advanced")
	}
	mk(0, "rollback", "--plan", pending)
	mk(0, "renew", "--all", "--independent", "--apply")
	mk(0, "renew", "--all", "--independent", "--check")
}
