package app

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func rotationOutputs(t *testing.T, dirs ...string) string {
	t.Helper()
	dir := canonicalManagedTestDir(t, t.TempDir())
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	pub, err := generateManagedVerifier(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	for i, target := range dirs {
		id := []string{"alpha", "beta"}[i]
		cfg := managed.Project{Version: 7, ID: id, CA: "dev", Certificates: []managed.Certificate{{ID: "api", Names: []string{"localhost"}, ECDSA: true}},
			Deployments: []managed.Destination{{ID: "local", Kind: "file", Directory: target, Certificates: []string{"api"}}},
			Checks:      []managed.Check{{ID: "remote", Kind: "external_tls", Deployment: "local", Certificate: "api", VerifierKey: pub, Address: "localhost:8443"}}}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	return root
}

func assertRotationBlocked(t *testing.T, root string, count int, reason string) {
	t.Helper()
	before := inspectionFiles(t, filepath.Dir(root))
	for _, args := range [][]string{{"rotation-plan"}, {"rotate", "--apply", "--ecdsa"}} {
		r, err := v3Command(t, root, nil, args[0], args[1:]...)
		if !errors.Is(err, errDoctorAttention) || r.RotationPlan == nil || r.RotationPlan.Blocked != count || r.RotationPlan.Ready != 0 {
			t.Errorf("%s: %v, preflight=%+v, previous=%s", args[0], err, r.RotationPlan, r.Authority.Previous)
			continue
		}
		for _, row := range r.RotationPlan.Projects {
			if row.Status != "blocked" || !strings.Contains(strings.Join(row.Blockers, " "), reason) {
				t.Errorf("unexpected blocker: %+v", row)
			}
		}
	}
	if !reflect.DeepEqual(before, inspectionFiles(t, filepath.Dir(root))) {
		t.Fatal("blocked rotation changed files")
	}
}

func TestRotationConflictingOutputs(t *testing.T) {
	for _, target := range []string{"shared", "shared/child"} {
		t.Run(target, func(t *testing.T) {
			root := rotationOutputs(t, "shared", target)
			assertRotationBlocked(t, root, 2, "resource")
		})
	}
	root := rotationOutputs(t, "shared", "shared-other")
	if ready := v3OK(t, root, "rotation-plan").RotationPlan.Ready; ready != 2 {
		t.Fatal(ready)
	}
}

func TestRotationOccupiedOutput(t *testing.T) {
	root := rotationOutputs(t, "local")
	dir := filepath.Join(filepath.Dir(root), "local")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if ready := v3OK(t, root, "rotation-plan").RotationPlan.Ready; ready != 1 {
		t.Fatal(ready)
	}
	if err := os.WriteFile(filepath.Join(dir, "existing.txt"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	assertRotationBlocked(t, root, 1, "must be empty")
}

func TestRotationExistingManifest(t *testing.T) {
	root := rotationOutputs(t, "local")
	dir := filepath.Join(filepath.Dir(root), "local")
	s, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.updateFileManifest(dir, "alpha", true, nil); err != nil {
		t.Fatal(err)
	}
	if ready := v3OK(t, root, "rotation-plan").RotationPlan.Ready; ready != 1 {
		t.Fatal(ready)
	}
	if err := writeCAState(filepath.Join(dir, managedFileManifestName), managedFileManifest{Version: 1, Project: "other", Owner: s.fileOwner("other"), Phase: "inactive"}); err != nil {
		t.Fatal(err)
	}
	assertRotationBlocked(t, root, 1, "belongs to another")
}
