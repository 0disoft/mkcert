package main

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
)

func TestVerifiedRetirementRechecksSnapshotUnderLock(t *testing.T) {
	dir, _ := setupIssuance(t)
	old, oldFile := newTestPublicCA(t)
	next, nextFile := newTestPublicCA(t)
	state := rotationTestState(t, filepath.Dir(oldFile), fingerprint(old.Raw), filepath.Dir(nextFile), fingerprint(next.Raw))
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
				previous := readTestFile(t, dest)
				t.Cleanup(func() {
					if err := os.WriteFile(dest, previous, 0600); err != nil {
						t.Error(err)
					}
				})
				if err := os.WriteFile(dest, readTestFile(t, filepath.Join(state.OldDir, file)), 0600); err != nil {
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
