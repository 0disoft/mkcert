package app

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/testutil"
	"filippo.io/mkcert/internal/verification"
)

func TestVerifiedRetirementRechecksSnapshotUnderLock(t *testing.T) {
	dir, _ := setupIssuance(t)
	old, oldFile := newTestPublicCA(t)
	next, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, filepath.Dir(oldFile), certificate.Fingerprint(old.Raw), filepath.Dir(nextFile), certificate.Fingerprint(next.Raw))
	state.Version, state.Phase, state.BaseDir = 2, "active", state.OldDir
	state.Generation, state.Revision = 1, 1
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAROOT", state.BaseDir)
	cert, key := filepath.Join(dir, "service.pem"), filepath.Join(dir, "service-key.pem")
	if _, err := runProjectCLI("-ecdsa", "-cert-file", cert, "-key-file", key, "localhost"); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		modify     func(*testing.T)
	}{
		{"rollback and reactivate", "CA rotation changed during service verification", func(t *testing.T) {
			unlock, err := lockCAState(filepath.Join(state.BaseDir, rotationLockName))
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			if err := state.setPhase("prepared"); err != nil {
				t.Fatal(err)
			}
			if err := state.setPhase("active"); err != nil {
				t.Fatal(err)
			}
		}},
		{"next root replaced", "CA fingerprint changed", func(t *testing.T) {
			for _, file := range []string{rootName, rootKeyName} {
				dest := filepath.Join(state.NextDir, file)
				previous := testutil.ReadFile(t, dest)
				t.Cleanup(func() {
					if err := os.WriteFile(dest, previous, 0600); err != nil {
						t.Error(err)
					}
				})
				if err := os.WriteFile(dest, testutil.ReadFile(t, filepath.Join(state.OldDir, file)), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			connected := make(chan struct{}, 1)
			proceed := make(chan struct{})
			defer func() {
				select {
				case <-proceed:
				default:
					close(proceed)
				}
			}()
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			server.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				connected <- struct{}{}
				<-proceed
				return &pair, nil
			}}
			server.StartTLS()
			t.Cleanup(server.Close)
			config := filepath.Join(dir, "rotation-project.json")
			name := "localhost"
			writeTestProject(t, config, projectConfig{SchemaVersion: 2, Entries: []projectEntry{
				{ID: "web", Names: []string{name}, CertFile: "service.pem", KeyFile: "service-key.pem",
					Endpoints: projectEndpointList{{Address: server.Listener.Addr().String(), ServerName: &name}}},
			}})
			type outcome struct {
				raw []byte
				err error
			}
			result := make(chan outcome, 1)
			oldSHA := state.OldSHA256
			go func() {
				raw, err := runProjectCLI("-rotate-ca", "retire", "-sha256", oldSHA, "-config", config, "-timeout", "10s", "-json")
				result <- outcome{raw, err}
			}()
			select {
			case <-connected:
			case finished := <-result:
				t.Fatalf("verification did not reach TLS: %s (%v)", finished.raw, finished.err)
			case <-time.After(10 * time.Second):
				t.Fatal("verification did not start")
			}
			tc.modify(t)
			close(proceed)
			finished := <-result
			var report rotationReport
			if err := json.Unmarshal(finished.raw, &report); err != nil || finished.err == nil || !strings.Contains(finished.err.Error(), tc.want) ||
				report.ServiceVerification == nil || report.ServiceVerification.Status != "verified" || report.Phase != "active" {
				t.Fatalf("unexpected retirement result: %s (%v, %v)", finished.raw, finished.err, err)
			}
			persisted, err := loadRotation(state.BaseDir)
			if err != nil || persisted.Phase != "active" || persisted.RetirementScope != "" {
				t.Fatalf("verification failure changed retirement state: %+v (%v)", persisted, err)
			}
			if _, err := os.Stat(filepath.Join(state.OldDir, rotationRetirementName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("retirement unexpectedly wrote an outcome: %v", err)
			}
		})
	}
}

func TestMTLSRetirementGateDoesNotRetireOnFailedHealth(t *testing.T) {
	f := makeMTLSFixture(t)
	old, oldFile := newTestPublicCA(t)
	state := rotationTestState(t, filepath.Dir(oldFile), certificate.Fingerprint(old.Raw), f.ca, certificate.Fingerprint(f.root.Raw))
	state.Version, state.Phase, state.BaseDir = 2, "active", state.OldDir
	state.Generation, state.Revision = 1, 1
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	server := f.serve(t, &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	f.pointTo(t, server, "/ready")
	t.Setenv("CAROOT", state.BaseDir)
	args := []string{"-rotate-ca", "retire", "-sha256", state.OldSHA256, "-config", f.configPath, "-entry", "web", "-json"}
	for _, reason := range []string{"mtls_not_enabled", "health_check_failed"} {
		raw, runErr := runProjectCLI(args...)
		var report rotationReport
		if err := json.Unmarshal(raw, &report); err != nil || runErr == nil || report.Phase != "active" ||
			report.ServiceVerification == nil || len(report.ServiceVerification.Results) != 1 ||
			report.ServiceVerification.Results[0].ReasonCode != reason {
			t.Fatalf("expected gated retirement %q: %s (%v, %v)", reason, raw, runErr, err)
		}
		persisted, err := loadRotation(state.BaseDir)
		if err != nil || persisted.Phase != "active" || persisted.RetirementScope != "" {
			t.Fatalf("failed verification changed the retirement state: %+v (%v)", persisted, err)
		}
		if _, err := os.Stat(filepath.Join(state.OldDir, rotationRetirementName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed verification wrote a retirement outcome: %v", err)
		}
		args = append(args, "-mtls")
	}
}

func TestRetirementScopeIncludesMTLSInputsAndPreservesLegacyDigest(t *testing.T) {
	endpoint := projectTLSEndpoint{Endpoint: verification.Endpoint{Address: "localhost:443", Name: "localhost"}}
	plan := projectPlan{pairs: []projectPair{{id: "web", output: certificateOutput{file: "server.pem"}, endpoints: []projectTLSEndpoint{endpoint}}},
		clients: map[string]certificateOutput{"operator": {file: "client.pem", keyFile: "client-key.pem"}}}
	legacy := certificate.Fingerprint([]byte(`[["web","server.pem","localhost:443","localhost"]]`))
	if scope, err := projectRetirementScope(plan); err != nil || scope != legacy {
		t.Fatalf("legacy retirement scope changed: %q (%v)", scope, err)
	}
	target := &plan.pairs[0].endpoints[0]
	target.clientEntry, target.healthPath = "operator", "/ready"
	original, err := projectRetirementScope(plan)
	if err != nil || original == legacy {
		t.Fatalf("missing mTLS retirement scope: %q (%v)", original, err)
	}
	target.healthPath = "/different"
	if scope, err := projectRetirementScope(plan); err != nil || scope == original {
		t.Fatalf("health path did not change the retirement scope: %q (%v)", scope, err)
	}
	target.healthPath = "/ready"
	plan.clients["operator"] = certificateOutput{file: "client.pem", keyFile: "different-key.pem"}
	if scope, err := projectRetirementScope(plan); err != nil || scope == original {
		t.Fatalf("client key path did not change the retirement scope: %q (%v)", scope, err)
	}
}
