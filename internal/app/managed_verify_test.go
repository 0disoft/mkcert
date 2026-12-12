package app

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

func TestManagedNodeProbeUsesEscapedHealthPath(t *testing.T) {
	project := managed.Project{Version: 6, ID: "app", CA: "dev", Compose: "compose.yaml",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}},
		Targets:      []managed.Target{{ID: "web", Service: "web", Certificate: "web"}},
		Checks: []managed.Check{
			{ID: "tls", Kind: "tls", Certificate: "web", Target: "web", Address: "localhost:8443"},
			{ID: "ready", Kind: "node", Certificate: "web", Service: "web", Port: 3000, Path: "/준비/already%2Fescaped"},
		},
	}
	path := filepath.Join(t.TempDir(), "project.json")
	input, err := prepareManagedProject(project, path, "dev")
	if err != nil {
		t.Fatalf("manifest rejected a valid health path: %v", err)
	}
	checks, err := prepareManagedVerification(input.config)
	if err != nil {
		t.Fatal(err)
	}
	const want = "/%EC%A4%80%EB%B9%84/already%2Fescaped"
	leaf := certificate.Fingerprint([]byte("active leaf fixture"))
	execPath := make(chan string, 1)
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		got := args[len(args)-2]
		execPath <- got
		if got != want {
			return nil, fmt.Errorf("Node cannot use the unescaped readiness path %q", got)
		}
		body, err := json.Marshal(map[string]string{"status": "ready", "peer_leaf_sha256": leaf})
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"http_status": 200, "body": string(body)})
	}
	compose := projectCompose{file: input.composeFile, name: "app", run: run}
	config := managed.ComposeConfiguration{Services: map[string]managed.ComposeServiceConfig{"web": {}}}
	results := newNodeProbeResults(checks.nodes, map[string]string{"web": leaf})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = verifyNodeProbeResults(ctx, compose, config, results)
	select {
	case got := <-execPath:
		if got != want {
			t.Fatalf("Node exec readiness path = %q, want %q", got, want)
		}
	default:
		t.Fatalf("readiness check did not invoke Node: %+v, %v", results, err)
	}
	if err != nil || len(results) != 1 || results[0].Status != "ready" {
		t.Fatalf("readiness probe failed: %+v, %v", results, err)
	}
}
