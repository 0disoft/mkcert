package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

func managedMTLSTestProject() managed.Project {
	client, health := "frontend", "/probe"
	return managed.Project{
		Version: 6, ID: "app", CA: "dev", Compose: "compose.yaml",
		Certificates: []managed.Certificate{
			{ID: "api", Names: []string{"localhost", "api"}, ECDSA: true},
			{ID: client, Names: []string{"frontend"}, ECDSA: true, Client: true},
		},
		Targets: []managed.Target{
			{ID: "api", Service: "api", Certificate: "api"},
			{ID: client, Service: "frontend", Certificate: client},
		},
		Checks: []managed.Check{
			{ID: "mutual", Kind: "tls", Certificate: "api", Target: "api", Address: "localhost:8443",
				ClientCertificate: &client, HealthPath: &health, ClientTarget: client, ClientProbe: &managed.ClientProbe{Port: 3000, Path: "/probe"}},
		},
	}
}

func TestManagedMTLSStagesOverlappingTrustBeforeNewLeaves(t *testing.T) {
	dir := t.TempDir()
	store, err := openManagedStore(dir, "dev", true)
	if err != nil {
		t.Fatal(err)
	}
	config := managedMTLSTestProject()
	input, err := prepareManagedProject(config, filepath.Join(dir, "project.json"), "dev")
	if err != nil {
		t.Fatal(err)
	}
	original, err := store.createRoot(true)
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.createRoot(true)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot, err := store.certificate(original, true)
	if err != nil {
		t.Fatal(err)
	}
	newRoot, err := store.certificate(next, true)
	if err != nil {
		t.Fatal(err)
	}
	p := managedPlan{Current: original, Digest: input.digest, ComposeFile: input.composeFile, ComposeName: "demo", ComposeDigest: input.digest}
	d, err := store.stageDeployment(&p, input, oldRoot)
	if err != nil {
		t.Fatal(err)
	}
	p.Previous, p.OldCA, p.Current = d, original, next
	overlap, err := store.stageOverlapDeployment(p, config, oldRoot)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := store.stageDeployment(&p, input, newRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, cert := range config.Certificates {
		if d.Leaves[cert.ID] != overlap.Leaves[cert.ID] || overlap.Leaves[cert.ID] == changed.Leaves[cert.ID] {
			t.Fatalf("trust preparation changed certificate %q or the deployment failed to change it", cert.ID)
		}
	}
	if !slices.Equal(overlap.TrustRoots, []string{original, next}) || !slices.Equal(changed.TrustRoots, []string{next, original}) {
		t.Fatalf("unexpected trust sequence: %+v, %+v", overlap.TrustRoots, changed.TrustRoots)
	}
	if err := store.verifyArtifact(*overlap, config, oldRoot); err != nil {
		t.Fatal(err)
	}
	if err := store.verifyArtifact(*changed, config, newRoot); err != nil {
		t.Fatal(err)
	}
	keyPath := store.certificateOutput(changed.Artifact, "frontend").file
	if err := os.WriteFile(filepath.Join(filepath.Dir(keyPath), "ca.pem"), []byte("invalid bundle"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.verifyArtifact(*changed, config, newRoot); err == nil {
		t.Fatal("changed trust bundle passed artifact verification")
	}
	config.Checks[0].ClientProbe = nil
	if _, err := prepareManagedProject(config, filepath.Join(dir, "project.json"), "dev"); err == nil || !strings.Contains(err.Error(), "client probe") {
		t.Fatalf("managed mTLS was accepted without a live client probe: %v", err)
	}
}

func TestManagedMTLSClientProofRequiresBothCertificates(t *testing.T) {
	peer, client := certificate.Fingerprint([]byte("server")), certificate.Fingerprint([]byte("client"))
	for _, sample := range []struct{ got, wantStatus, wantReason string }{
		{client, "ready", "trusted"},
		{certificate.Fingerprint([]byte("previous client")), "failed", "client_certificate_mismatch"},
		{"", "failed", "client_certificate_mismatch"},
	} {
		body, err := json.Marshal(map[string]string{"status": "ready", "peer_leaf_sha256": peer, "client_leaf_sha256": sample.got})
		if err != nil {
			t.Fatal(err)
		}
		response, err := json.Marshal(map[string]any{"http_status": 200, "body": string(body)})
		if err != nil {
			t.Fatal(err)
		}
		result := nodeProbeResult{Status: "failed", ExpectedLeaf: peer, ExpectedClient: client}
		checkNodeProbeResponse(response, &result)
		if result.Status != sample.wantStatus || result.ReasonCode != sample.wantReason {
			t.Errorf("unexpected probe result %+v", result)
		}
	}
}
