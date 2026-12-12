package app

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/managed"
)

func TestHistoryRetention(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	s, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "config.json")
	cfg := managed.Project{Version: 6, ID: "alpha", CA: "dev", Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}}
	if err := writeCAState(config, cfg); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "register", "--config", config)
	a, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := s.projectSnapshot("alpha", a.ProjectRefs["alpha"])
	old := v3OK(t, root, "plan").PlanID
	recent := v3OK(t, root, "plan").PlanID
	first := v3OK(t, root, "plan").PlanID
	v3OK(t, root, "apply", "--plan", first)
	second := v3OK(t, root, "plan").PlanID
	v3OK(t, root, "apply", "--plan", second)
	current := v3OK(t, root, "plan").PlanID
	past := time.Now().Add(-100 * 24 * time.Hour)
	var bytes int64
	for _, path := range []string{snapshot, s.planPath(old)} {
		if err := os.Chtimes(path, past, past); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		bytes += info.Size()
	}
	preview := v3OK(t, root, "prune", "--older-than", "90d", "--keep-generations", "1").Prune
	if preview.Reclaimable != bytes || preview.Removed != 0 {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	v3OK(t, root, "status", "--plan", old)
	kept := v3OK(t, root, "prune", "--keep-generations", "20", "--apply").Prune
	if kept.Removed != 0 {
		t.Fatal("ignored generation threshold")
	}
	applied := v3OK(t, root, "prune", "--history", "--older-than", "90d", "--apply").Prune
	if applied.Removed != bytes {
		t.Fatalf("removed %d want %d", applied.Removed, bytes)
	}
	for _, path := range []string{snapshot, s.planPath(old)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("not removed: %s (%v)", path, err)
		}
	}
	v3OK(t, root, "status", "--plan", recent)
	v3OK(t, root, "prune", "--history", "--apply")
	if _, err := os.Stat(s.planPath(recent)); !os.IsNotExist(err) {
		t.Fatal("stale plan retained")
	}
	v3OK(t, root, "status", "--plan", current)
	v3OK(t, root, "rollback", "--plan", second)
	v3OK(t, root, "rollback", "--plan", first)
}

func TestInvalidRetention(t *testing.T) {
	for _, args := range [][]string{{"--older-than", "0d"}, {"--older-than", "-2h"}, {"--older-than", "999999999d"}, {"--keep-generations", "0"}, {"--keep-generations", "-1"}} {
		if _, err := parseManagedCommand(append([]string{"prune", "--ca", "dev", "--state", "dir", "--apply"}, args...), io.Discard); err == nil {
			t.Fatal(args)
		}
	}
}

func snapshotFixture(t testing.TB, n int) (managedStore, managed.Authority) {
	t.Helper()
	s := managedStore{dir: filepath.Join(t.TempDir(), "dev")}
	hash := strings.Repeat("a", 64)
	a := managed.Authority{Version: 3, ID: "dev", Current: hash, Epoch: 1, RegistryRevision: 1, Revision: 1, Projects: map[string]managed.ProjectState{}}
	for i := range n {
		id := fmt.Sprintf("p%d", i)
		a.Projects[id] = managed.ProjectState{Revision: 1, Registration: managed.Registration{ID: id, Digest: hash, Config: filepath.Join(s.dir, id+".json")}}
	}
	if err := s.save(&a); err != nil {
		t.Fatal(err)
	}
	return s, a
}

func TestSelectivePublication(t *testing.T) {
	s, a := snapshotFixture(t, 2)
	s.batch = newResourceIndex(a)
	other := s.projectSnapshot("p1", a.ProjectRefs["p1"])
	if err := os.Rename(other, other+".bak"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.load(); err == nil {
		t.Fatal("full read ignored missing sibling")
	}
	one, err := s.loadProjects("p0")
	if err != nil || len(one.Projects) != 1 {
		t.Fatalf("select: %v", err)
	}
	slot := one.LookupProject("p0")
	slot.Revision++
	one.SetProject(slot)
	if err := s.saveChanges(&one, "p0"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other+".bak", other); err != nil {
		t.Fatal(err)
	}
	full, err := s.load()
	if err != nil || full.ProjectRefs["p1"] != a.ProjectRefs["p1"] || full.LookupProject("p0").Revision != 2 {
		t.Fatalf("lost update: %+v %v", full, err)
	}
	sibling := full.LookupProject("p1")
	sibling.Resources = []string{"compose/shared", "file/" + projectPathKey(s.dir)}
	sibling.Pending = newOperationID()
	full.SetProject(sibling)
	if err := s.saveChanges(&full, "p1"); err != nil {
		t.Fatal(err)
	}
	latest, err := s.loadProjects("p0")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.checkClaims(latest, "p0", []string{"file/" + projectPathKey(filepath.Join(s.dir, "child"))}); err == nil {
		t.Fatal("missed nested output conflict")
	}
	if err := s.checkComposeName(latest, "p0", "shared"); err == nil {
		t.Fatal("missed Compose reservation")
	}
}

func BenchmarkSnapshotRead(b *testing.B) {
	s, _ := snapshotFixture(b, 100)
	for _, id := range []string{"", "p0"} {
		name := "full"
		if id != "" {
			name = "selected"
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if _, err := s.loadProjects(id); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
