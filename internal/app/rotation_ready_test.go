package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/certificate"
)

func TestReadyRetirementRequiresCurrentDeploymentAndNodeVerification(t *testing.T) {
	f := newComposeDeploymentFixture(t)
	f.project.SchemaVersion = 5
	f.project.NodeProbes = []nodeProbe{{ID: "frontend-to-api", Service: "web", Port: 3000, Path: "/ready", Entry: "api"}}
	writeTestProject(t, f.config, f.project)
	oldDir := getCAROOT()
	old := readCertificate(t, filepath.Join(oldDir, rootName))
	next, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, oldDir, certificate.Fingerprint(old.Raw), filepath.Dir(nextFile), certificate.Fingerprint(next.Raw))
	state.Version, state.Phase, state.BaseDir = 2, "active", state.OldDir
	state.Generation, state.Revision = 1, 1
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	nodeStatus := 503
	var duringProbe func()
	run := func(ctx context.Context, dir string, args ...string) ([]byte, error) {
		if !slices.Contains(args, "exec") {
			return f.compose(ctx, dir, args...)
		}
		if duringProbe != nil {
			duringProbe()
		}
		body := `{"status":"failed","reason_code":"ca_untrusted"}`
		if nodeStatus == 200 {
			body = fmt.Sprintf(`{"status":"ready","peer_leaf_sha256":%q}`, certificate.Fingerprint(f.certs["api"].Load().Certificate[0]))
		}
		return json.Marshal(map[string]any{"http_status": nodeStatus, "body": body})
	}
	retire := func() (rotationReport, error) {
		t.Helper()
		command, err := parseCommand([]string{"-rotate-ca", "retire", "-sha256", state.OldSHA256,
			"-config", f.config, "-require-project-ready", "-timeout", "30s"}, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		return command.retireVerifiedRotationWithCompose(state.BaseDir, run)
	}
	wantActive := func() {
		t.Helper()
		got, err := loadRotation(state.BaseDir)
		if err != nil || got.Phase != "active" || got.RetirementScope != "" {
			t.Fatalf("failed readiness check changed CA state: %+v, %v", got, err)
		}
		if _, err := os.Stat(filepath.Join(state.OldDir, rotationRetirementName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("retirement wrote an outcome before readiness: %v", err)
		}
	}

	if _, err := retire(); err == nil || !strings.Contains(err.Error(), "missing verified Compose deployment") {
		t.Fatalf("retirement accepted a missing receipt: %v", err)
	}
	wantActive()
	deployed, err := f.run("apply")
	if err != nil || deployed.Status != "applied" || !deployed.ReceiptRecorded || len(f.reloads) != 1 {
		t.Fatalf("overlap deployment failed to replace old-CA leaves: %+v, %v", deployed, err)
	}
	if err := state.setPhase("prepared"); err != nil {
		t.Fatal(err)
	}
	if err := state.setPhase("active"); err != nil {
		t.Fatal(err)
	}
	if _, err := retire(); err == nil || !strings.Contains(err.Error(), "receipt does not match") {
		t.Fatalf("retirement accepted a receipt from before reactivation: %v", err)
	}
	wantActive()
	deployed, err = f.run("apply")
	if err != nil || deployed.Status != "unchanged" || !deployed.ReceiptRecorded || len(f.reloads) != 1 {
		t.Fatalf("could not renew the receipt without restarting: %+v, %v", deployed, err)
	}
	report, err := retire()
	if err == nil || !report.DeploymentReceiptVerified || report.ServiceVerification == nil ||
		report.ServiceVerification.Status != "verified" || len(report.NodeVerification) != 1 ||
		report.NodeVerification[0].ReasonCode != "ca_untrusted" {
		t.Fatalf("retirement did not detect Node trust failure: %+v, %v", report, err)
	}
	wantActive()

	nodeStatus = 200
	duringProbe = func() {
		changed := f.project
		changed.NodeProbes = slices.Clone(changed.NodeProbes)
		changed.NodeProbes[0].Path = "/other"
		data, marshalErr := json.Marshal(changed)
		if marshalErr != nil || os.WriteFile(f.config, data, 0600) != nil {
			t.Error("could not change the readiness scope during verification")
		}
	}
	report, err = retire()
	if err == nil || !strings.Contains(err.Error(), "scope changed during verification") || len(report.NodeVerification) != 1 ||
		report.NodeVerification[0].Status != "ready" {
		t.Fatalf("retirement did not reach the scope change check: TLS %+v, Node %+v, error %v", report.ServiceVerification, report.NodeVerification, err)
	}
	wantActive()

	writeTestProject(t, f.config, f.project)
	duringProbe = nil
	command, err := parseCommand([]string{"-rotate-ca", "retire", "-sha256", state.OldSHA256,
		"-config", f.config}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	plan, _, err := command.prepareProjectTLSVerification(false)
	if err != nil {
		t.Fatal(err)
	}
	deployedPlan, err := composeDeploymentPlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	receiptState, err := deploymentStateFor(state.BaseDir, deployedPlan)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := receiptState.readReceipt()
	if err != nil {
		t.Fatal(err)
	}
	state.RetirementScope, err = readinessRetirementScope(plan, receipt, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.setPhase("retiring"); err != nil {
		t.Fatal(err)
	}
	if _, err := command.retireVerifiedRotationWithCompose(state.BaseDir, run); err == nil ||
		!strings.Contains(err.Error(), "original TLS verification scope") {
		t.Fatalf("guarded retirement resumed with only TLS verification: %v", err)
	}
}
