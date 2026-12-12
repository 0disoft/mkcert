package app

import (
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

func TestProjectModelsPreserveManifest(t *testing.T) {
	dir := t.TempDir()
	entry := projectEntry{ID: "web", Names: []string{"localhost"}, ECDSA: true, Days: 15}
	for _, version := range []int{6, 7} {
		src := managed.Project{ID: "app", Version: version, CA: "dev", Certificates: []managed.Certificate{entry.certificateSpec()},
			Checks: []managed.Check{{ID: "live", Certificate: "web", Target: "web", Kind: "tls", Address: "localhost:8443"}}}
		binding := managed.Target{Service: "web", Certificate: "web"}
		if version == 6 {
			binding.ID = "web"
			src.Compose = "compose.yaml"
			src.Targets = []managed.Target{binding}
		} else {
			src.Deployments = []managed.Destination{{ID: "gateway", Kind: "compose", File: "compose.yaml", Bindings: []managed.Target{binding}}}
			src.Checks[0].Deployment = "gateway"
		}
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatal(err)
		}
		normalized, err := prepareManagedProject(src, filepath.Join(dir, "project.json"), "dev")
		if err != nil {
			t.Fatal(err)
		}
		if normalized.digest != certificate.Fingerprint(raw) || !reflect.DeepEqual(normalized.config.Manifest(), src) || normalized.config.Targets[0].ID != "web" || normalized.config.Version != version {
			t.Fatal("changed source identity", version)
		}
		if version == 7 && src.Deployments[0].Bindings[0].ID != "" {
			t.Fatal("modified original binding")
		}
	}
}

func TestSharedIssuanceAssessment(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)}
	cert := managed.Certificate{ID: "web", Names: []string{"localhost"}, Days: 7, ECDSA: true}
	tpl, err := projectTemplate(cert)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := assessIssuance(existingPair{reason: "pair_missing"}, &issuanceSpec{template: *tpl, days: 7, ecdsa: true}, ca, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := (managedStore{}).prepareManagedIssuance(&managedPlan{}, managed.Project{Certificates: []managed.Certificate{cert}}, ca, now)
	if err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	row := describeManagedRenewal(rows[0])
	if legacy.action != "create" || row.Action != legacy.action || row.Reason != "missing_pair" || legacy.reason != "pair_missing" || !row.NotAfter.Equal(*legacy.notAfter) {
		t.Fatal(legacy, row)
	}
}
