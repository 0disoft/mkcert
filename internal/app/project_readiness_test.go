package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/certificate"
)

func TestProjectReadinessReportsHostAndNodeIndependently(t *testing.T) {
	f := makeMTLSFixture(t)
	server := f.serve(t, &tls.Config{}, func(http.ResponseWriter, *http.Request) {
		t.Error("host leaf verification unexpectedly sent an HTTP request")
	})
	composeFile := "compose.yaml"
	if err := os.WriteFile(filepath.Join(f.dir, composeFile), []byte("name: readiness\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.config.SchemaVersion, f.config.ComposeFile = 5, &composeFile
	name := "localhost"
	f.config.Entries[0].Endpoints = projectEndpointList{{Address: server.Listener.Addr().String(), ServerName: &name}}
	f.config.NodeProbes = []nodeProbe{{ID: "frontend-to-web", Service: "frontend", Port: 3000, Path: "/ready", Entry: "web"}}
	writeTestProject(t, f.configPath, f.config)
	sha := certificate.Fingerprint(f.server.Certificate[0])
	root := filepath.Join(f.ca, rootName)
	for _, tc := range []struct {
		name, body, reason string
		http               int
	}{
		{"trusted", fmt.Sprintf(`{"status":"ready","peer_leaf_sha256":%q}`, sha), "trusted", 200},
		{"untrusted", `{"status":"failed","reason_code":"ca_untrusted"}`, "ca_untrusted", 503},
		{"different leaf", fmt.Sprintf(`{"status":"ready","peer_leaf_sha256":%q}`, strings.Repeat("0", 64)), "upstream_certificate_mismatch", 200},
		{"missing evidence", `{"status":"ready"}`, "probe_response_invalid", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command, err := parseCommand([]string{"-check-project-ready", "-config", f.configPath, "-json",
				"-ca-bundle", root, "-sha256", certificate.Fingerprint(f.root.Raw)}, &bytes.Buffer{})
			if err != nil || command.action != commandCheckProjectReady {
				t.Fatalf("parse command: %+v, %v", command, err)
			}
			run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if slices.Contains(args, "config") {
					return []byte(`{"name":"readiness","services":{"frontend":{}}}`), nil
				}
				tail := []string{"frontend", "node", "--eval", nodeReadinessRequest, "--", "3000", "/ready"}
				if len(args) < len(tail)+1 || !slices.Equal(args[len(args)-len(tail)-1:len(args)-1], tail) {
					return nil, fmt.Errorf("unexpected Compose probe command")
				}
				return json.Marshal(map[string]any{"http_status": tc.http, "body": tc.body})
			}
			var out bytes.Buffer
			err = command.runProjectReadiness(&out, run)
			var report projectReadinessReport
			decodeErr := json.Unmarshal(out.Bytes(), &report)
			ready := tc.reason == "trusted"
			if (err == nil) != ready || (report.Status == "ready") != ready || decodeErr != nil ||
				report.TLS == nil || report.TLS.Status != "verified" || len(report.Node) != 1 ||
				report.Node[0].ReasonCode != tc.reason || report.Node[0].ExpectedLeaf != sha {
				t.Fatalf("readiness = %s, error %v, decode %v", &out, err, decodeErr)
			}
		})
	}
}

func TestNodeProbeConfigurationRejectsInvalidTargets(t *testing.T) {
	entries := []projectEntry{{ID: "api", Endpoints: projectEndpointList{{Address: "localhost:8443"}}}}
	for _, probe := range []nodeProbe{
		{ID: "probe", Service: "--help", Port: 3000, Path: "/ready", Entry: "api"},
		{ID: "probe", Service: "frontend", Port: 0, Path: "/ready", Entry: "api"},
		{ID: "probe", Service: "frontend", Port: 3000, Path: "http://localhost/ready", Entry: "api"},
		{ID: "probe", Service: "frontend", Port: 3000, Path: "/ready", Entry: "unknown"},
	} {
		if _, err := prepareNodeProbes([]nodeProbe{probe}, entries, "compose.yaml"); err == nil {
			t.Errorf("accepted invalid probe %+v", probe)
		}
	}
}
