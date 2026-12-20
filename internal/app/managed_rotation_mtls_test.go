package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

// The adapter interprets generated Compose mounts. The server, client,
// certificate verification and client-readiness requests all use real TLS.
type rotationPeer struct {
	api, client tls.Certificate
	roots       *x509.CertPool
}

func (p *rotationPeer) probe(address string) ([]byte, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, &tls.Config{RootCAs: p.roots, ServerName: "localhost", Certificates: []tls.Certificate{p.client}})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprint(conn, "GET /probe HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(conn)
	if err != nil || len(data) == 0 {
		return nil, fmt.Errorf("mTLS exchange failed: %v", err)
	}
	body, _ := json.Marshal(map[string]string{"status": "ready", "peer_leaf_sha256": certificate.Fingerprint(conn.ConnectionState().PeerCertificates[0].Raw), "client_leaf_sha256": certificate.Fingerprint(p.client.Certificate[0])})
	return json.Marshal(map[string]any{"http_status": 200, "body": string(body)})
}

func rotationCompose(t *testing.T, change func(*rotationPeer) error) (string, composeCommand) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	var current atomic.Pointer[rotationPeer]
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }), ErrorLog: log.New(io.Discard, "", 0)}
	go server.Serve(tls.NewListener(listener, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		peer := current.Load()
		if peer == nil {
			return nil, errors.New("no generation")
		}
		return &tls.Config{Certificates: []tls.Certificate{peer.api}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: peer.roots}, nil
	}}))
	t.Cleanup(func() { listener.Close(); server.Close() })
	return addr, func(ctx context.Context, dir string, args ...string) ([]byte, error) {
		rendered := struct {
			Name     string                           `json:"name"`
			Services map[string]managedComposeService `json:"services"`
		}{"rotation", map[string]managedComposeService{"api": {}, "frontend": {}}}
		for i, arg := range args {
			if arg == "-f" && filepath.Base(args[i+1]) == "compose.json" {
				if err := readCAState(args[i+1], &rendered); err != nil {
					return nil, err
				}
			}
		}
		switch {
		case slices.Contains(args, "config"):
			return json.Marshal(rendered)
		case slices.Contains(args, "exec"):
			return current.Load().probe(addr)
		case slices.Contains(args, "ps"):
			return json.Marshal([]composeContainerStatus{{Service: "api", State: "running"}, {Service: "frontend", State: "running"}})
		case slices.Contains(args, "up"):
			peer := &rotationPeer{}
			for service, mount := range rendered.Services {
				if len(mount.Volumes) != 1 {
					return nil, fmt.Errorf("missing %s mount", service)
				}
				source := mount.Volumes[0].Source
				pair, err := tls.LoadX509KeyPair(filepath.Join(source, "tls.crt"), filepath.Join(source, "tls.key"))
				if err != nil {
					return nil, err
				}
				bundle, err := os.ReadFile(filepath.Join(source, "ca.pem"))
				if err != nil {
					return nil, err
				}
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(bundle) || peer.roots != nil && !peer.roots.Equal(roots) {
					return nil, fmt.Errorf("inconsistent mTLS trust")
				}
				peer.roots = roots
				if service == "api" {
					peer.api = pair
				} else {
					peer.client = pair
				}
			}
			if err := change(peer); err != nil {
				return nil, err
			}
			previous := current.Load()
			if previous != nil {
				if _, err := peer.probe(addr); err != nil {
					return nil, fmt.Errorf("incoming client cannot reach prior server: %w", err)
				}
			}
			current.Store(peer)
			if previous != nil {
				if _, err := previous.probe(addr); err != nil {
					return nil, fmt.Errorf("prior client cannot reach incoming server: %w", err)
				}
			}
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected Compose call %v", args)
	}
}

func TestProgressiveMTLSRotation(t *testing.T) {
	for _, mode := range []string{"rollback_stage", "rollback_all"} {
		t.Run(mode, func(t *testing.T) { testProgressiveRotation(t, mode, false) })
	}
}

func TestOverlapRollbackPreview(t *testing.T) {
	testProgressiveRotation(t, "rollback_stage", true)
}

func testProgressiveRotation(t *testing.T, mode string, manualRollback bool) {
	dir := canonicalManagedTestDir(t, t.TempDir())
	root, path := filepath.Join(dir, "state"), filepath.Join(dir, "project.json")
	var peers []*rotationPeer
	failed := false
	addr, run := rotationCompose(t, func(p *rotationPeer) error {
		if len(peers) == 2 && !failed {
			failed = true
			return errors.New("interrupt candidate deployment")
		}
		peers = append(peers, p)
		return nil
	})
	cfg := managedMTLSTestProject()
	cfg.Version = 9
	cfg.Deployments = []managed.Destination{
		{ID: "edge", Kind: "compose", File: cfg.Compose, Bindings: cfg.Targets},
		{ID: "local", Kind: "file", Directory: "local", Certificates: []string{"api"}},
	}
	cfg.Compose, cfg.Targets = "", nil
	name := "localhost"
	cfg.Checks[0].Address, cfg.Checks[0].ServerName, cfg.Checks[0].Deployment = addr, &name, "edge"
	cfg.Rollout = &managed.RolloutPolicy{OnFailure: mode, Stages: []managed.Stage{{ID: "first", Deployments: []string{"edge"}}, {ID: "second", Deployments: []string{"local"}, RequirePreviousHealthy: true}}}
	input, err := prepareManagedProject(cfg, path, "dev")
	if err != nil {
		t.Fatal(err)
	}
	baseline := &managed.Deployment{ProjectDigest: input.digest, ComposeFile: input.composeFile, ComposeID: input.composeID}
	input.config.Rollout.Stages[0].Deployments, input.config.Rollout.Stages[1].Deployments = []string{"local"}, []string{"edge"}
	if err := checkRotationPolicy(input, baseline); err == nil {
		t.Fatal("exporting a shared mTLS certificate before its service was accepted")
	}
	cfg.Rollout.Stages[0].Deployments, cfg.Rollout.Stages[1].Deployments = []string{"edge"}, []string{"local"}
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	ok := func(action string, args ...string) managedResponse {
		t.Helper()
		r, err := v3Command(t, root, run, action, args...)
		if err != nil {
			t.Fatal(action, err, r.Plan)
		}
		return r
	}
	ok("init", "--ecdsa")
	ok("register", "--config", path)
	ok("apply", "--plan", ok("plan").PlanID)
	if r := ok("rotation-plan"); r.RotationPlan.Dependencies != 1 {
		t.Fatal(r)
	}
	interrupted, err := v3Command(t, root, run, "rotate", "--apply", "--ecdsa", "--timeout", "3s")
	if err == nil || interrupted.Plan == nil || !interrupted.Plan.OverlapReady || interrupted.Plan.Rollout["edge"] != "restored" {
		t.Fatal(err, interrupted.Plan)
	}
	if manualRollback {
		before := len(peers)
		if before == 0 || len(peers[before-1].roots.Subjects()) != 2 {
			t.Fatal("expected overlapping roots after stage rollback")
		}
		preview := ok("diff", "--plan", interrupted.PlanID, "--operation", "rollback").Diff
		if len(peers) != before {
			t.Fatal("preview changed Compose")
		}
		rolled := ok("rollback", "--plan", interrupted.PlanID)
		if rolled.Phase != "rolled_back" || len(peers) != before+1 || !peers[before].roots.Equal(peers[0].roots) {
			t.Fatal("full rollback did not restore original Compose trust")
		}
		if preview.Affected != 1 || preview.Recovery.ArtifactStatus != "available" || len(preview.Deployments) != 2 {
			t.Fatalf("wrong rollback impact: %d, %s, %+v", preview.Affected, preview.Recovery.ArtifactStatus, preview.Deployments)
		}
		for _, row := range preview.Deployments {
			if row.ID == "edge" && row.Action != "restore_previous" || row.ID == "local" && row.Action != "unchanged" {
				t.Fatal(row)
			}
		}
		return
	}
	if mode == "rollback_all" {
		if interrupted.Plan.Phase != "rolled_back" || len(peers) != 4 || !peers[3].roots.Equal(peers[0].roots) {
			t.Fatal("old-only trust was not restored", interrupted.Plan)
		}
		peers = peers[3:]
		failed = true
	}
	migrated := ok("rotate", "--resume")
	if mode == "rollback_all" {
		if len(peers) != 3 || migrated.Rotation.Projects[0].Plan == interrupted.PlanID {
			t.Fatal("full rollback requires a fresh plan")
		}
	} else if len(peers) != 4 || migrated.Rotation.Projects[0].Plan != interrupted.PlanID {
		t.Fatal("stage retry must reuse its plan")
	}
	n := len(peers)
	if migrated.Phase != "awaiting_confirmation" || migrated.Authority.Previous == "" {
		t.Fatal(migrated, len(peers))
	}
	if !slices.Equal(peers[0].api.Certificate[0], peers[1].api.Certificate[0]) || slices.Equal(peers[1].api.Certificate[0], peers[n-1].api.Certificate[0]) || len(peers[1].roots.Subjects()) != 2 || len(peers[n-1].roots.Subjects()) != 2 {
		t.Fatal("incorrect overlap sequence")
	}
	done := ok("rotate", "--resume", "--confirm-retire", migrated.Rotation.ID)
	if done.Phase != "complete" || done.Authority.Previous != "" || len(peers) != n+1 || len(peers[n].roots.Subjects()) != 1 || !slices.Equal(peers[n-1].client.Certificate[0], peers[n].client.Certificate[0]) {
		t.Fatal(done, len(peers))
	}
	if ok("rotate", "--resume").Phase != "complete" || len(peers) != n+1 {
		t.Fatal("replayed completed operation")
	}
}
