package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/managed"
)

func auditFixture(t *testing.T) (string, managedStore) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	cfg := managed.Project{Version: 6, CA: "dev", ID: "app", Certificates: []managed.Certificate{{ID: "api", Names: []string{"localhost"}, ECDSA: true}}}
	path := filepath.Join(dir, "project.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "register", "--config", path)
	s, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	return root, s
}

func TestIncrementalEvents(t *testing.T) {
	root, s := auditFixture(t)
	id := v3OK(t, root, "plan").PlanID
	old := planRun{Started: time.Now().UTC().Add(-time.Hour), Operation: "apply", Phase: "planned", Reason: "apply_failed"}
	if err := writeCAState(s.planPath(id)+".runs", []planRun{old}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		run := planRun{ID: newOperationID(), Started: time.Now().UTC(), Operation: "resume", Phase: "staged", Checks: []auditCheck{{ID: "api", Reason: strings.Repeat("a", 400000)}}}
		for j := 0; j < 2; j++ {
			if err := s.appendRun(id, run); err != nil {
				t.Fatal(err)
			}
		}
	}
	response := v3OK(t, root, "apply", "--plan", id)
	if response.AuditStatus != "recorded" || response.DeploymentStatus != "complete" {
		t.Fatal(response)
	}
	runs := v3OK(t, root, "inspect", "--plan", id).Audit.Plans[0].Runs
	if len(runs) != 5 || runs[0].Reason != "apply_failed" || runs[4].ID != response.ExecutionID {
		t.Fatal("lost or duplicated events")
	}
	path := filepath.Join(s.planPath(id)+".events", response.ExecutionID+".jsonl")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readRuns(id); err == nil {
		t.Fatal("accepted torn event")
	}
}

func TestAuditFailureAfterCommit(t *testing.T) {
	root, s := auditFixture(t)
	id := v3OK(t, root, "plan").PlanID
	if err := os.WriteFile(s.planPath(id)+".events", []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := v3Command(t, root, nil, "apply", "--plan", id)
	if err == nil || r.Reason != "audit_write_failed" || r.AuditStatus != "failed" || r.DeploymentStatus != "complete" || r.Phase != "complete" {
		t.Fatalf("%+v %v", r, err)
	}
	if v3OK(t, root, "resume", "--plan", id).Phase != "complete" {
		t.Fatal("lost committed deployment")
	}
}

func TestHistoryAfterClockMovesBack(t *testing.T) {
	root, s := auditFixture(t)
	id := v3OK(t, root, "plan").PlanID
	p, err := s.loadPlan(id)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a failed resume logged before the system clock was corrected.
	later := time.Now().UTC().Add(time.Hour)
	var report managedReport
	if err := s.recordRun(p, "resume", later, os.ErrInvalid, &report); err != os.ErrInvalid || report.AuditStatus != "recorded" {
		t.Fatalf("record resume: %v, %s", err, report.AuditStatus)
	}
	v3OK(t, root, "apply", "--plan", id)
	runs := v3OK(t, root, "inspect", "--plan", id).Audit.Plans[0].Runs
	if len(runs) != 2 || runs[1].ID != report.ExecutionID {
		t.Fatalf("unexpected chronological order: %+v", runs)
	}
	for _, mode := range []string{"cached", "legacy", "rebuilt"} {
		if mode == "legacy" {
			path := filepath.Join(s.historyCache(), id[:2]+".json")
			rows := readShard(path)
			entry := rows[id]
			entry.Chronological = false
			entry.Action, entry.Status, entry.At = "apply", "success", runs[0].Started
			rows[id] = entry
			if err := writeCAState(path, rows); err != nil {
				t.Fatal(err)
			}
		}
		if mode == "rebuilt" {
			if err := os.Rename(s.historyCache(), s.historyCache()+".backup"); err != nil {
				t.Fatal(err)
			}
		}
		rows := v3OK(t, root, "history", "--operation", "resume", "--status", "failed").Audit.Plans
		if len(rows) != 1 || rows[0].ID != id || rows[0].Phase != "complete" {
			t.Errorf("%s history disagrees with inspect: %+v", mode, rows)
		}
		if rows := v3OK(t, root, "history", "--operation", "apply").Audit.Plans; len(rows) != 0 {
			t.Errorf("%s history selected the earlier apply", mode)
		}
	}
}

func TestHistoryPagesAndRebuild(t *testing.T) {
	root, s := auditFixture(t)
	for i := 0; i < 3; i++ {
		v3OK(t, root, "plan")
	}
	args := []string{"--project", "app", "--operation", "deploy", "--since", "30d", "--status", "planned", "--limit", "2"}
	first := v3OK(t, root, "history", args...).Audit
	if len(first.Plans) != 2 || first.NextCursor == "" {
		t.Fatal(first)
	}
	if err := os.Rename(s.historyCache(), s.historyCache()+".backup"); err != nil {
		t.Fatal(err)
	}
	second := v3OK(t, root, "history", append(args, "--cursor", first.NextCursor)...).Audit
	if len(second.Plans) != 1 || second.NextCursor != "" || second.Plans[0].ID == first.Plans[0].ID || second.Plans[0].ID == first.Plans[1].ID {
		t.Fatal(second)
	}
	if _, err := v3Command(t, root, nil, "history", "--cursor", first.NextCursor); err == nil {
		t.Fatal("accepted changed filters")
	}
	id := first.Plans[0].ID
	v3OK(t, root, "apply", "--plan", id)
	stale := first.Plans[1].ID
	if _, err := v3Command(t, root, nil, "apply", "--plan", stale); err == nil {
		t.Fatal("expected stale plan")
	}
	failed := v3OK(t, root, "history", "--operation", "apply", "--status", "failed").Audit
	if len(failed.Plans) != 1 || failed.Plans[0].ID != stale {
		t.Fatal(failed)
	}
	v3OK(t, root, "prune", "--history", "--apply")
	if _, err := os.Stat(s.planPath(stale) + ".events"); !os.IsNotExist(err) {
		t.Fatal("event directory retained", err)
	}
	if len(v3OK(t, root, "history").Audit.Plans) != 1 {
		t.Fatal("stale history index")
	}
}

func BenchmarkHistoryPage10000(b *testing.B) {
	s := managedStore{dir: b.TempDir()}
	if err := os.Mkdir(filepath.Join(s.dir, "plans"), 0700); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 10000; i++ {
		at := time.Unix(int64(i), 0).UTC()
		p := managedPlan{ID: newOperationID(), Kind: "deploy", Phase: "planned", Version: 3, Epoch: 1, Revision: 1, ProjectRevision: 1, Resources: []string{"file"}, Current: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64), Timeout: time.Second, Project: "app", Created: &at}
		data, err := json.Marshal(p)
		if err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(s.planPath(p.ID), data, 0600); err != nil {
			b.Fatal(err)
		}
	}
	c := managedCommand{project: "app", limit: 20}
	start := time.Now()
	if _, _, err := s.historyPage(c); err != nil {
		b.Fatal(err)
	}
	cold := time.Since(start)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, next, err := s.historyPage(c)
		if err != nil || len(rows) != 20 || next == "" || rows[19].Created.Unix() != 9980 {
			b.Fatal(len(rows), next, err)
		}
	}
	b.ReportMetric(float64(cold.Milliseconds()), "rebuild-ms")
}

func TestHistoryEpochModificationTime(t *testing.T) {
	for _, suffix := range []string{".json", ".runs", ".events"} {
		t.Run(suffix, func(t *testing.T) {
			root, s := auditFixture(t)
			id := v3OK(t, root, "plan").PlanID
			path := s.planPath(id)
			if len(v3OK(t, root, "history").Audit.Plans) != 1 {
				t.Fatal("expected the initial plan")
			}
			args := []string{"--status", "planned"}
			if suffix != ".json" {
				run := planRun{ID: newOperationID(), Started: time.Now().UTC(), Operation: "apply", Phase: "planned", Status: "failed"}
				if suffix == ".runs" {
					if err := writeCAState(path+suffix, []planRun{run}); err != nil {
						t.Fatal(err)
					}
				} else if err := s.appendRun(id, run); err != nil {
					t.Fatal(err)
				}
				path += suffix
				args = []string{"--status", "failed"}
			}
			epoch := time.Unix(0, 0)
			if err := os.Chtimes(path, epoch, epoch); err != nil {
				t.Fatal(err)
			}
			inspect := v3OK(t, root, "inspect", "--plan", id).Audit.Plans
			if len(inspect) != 1 || inspect[0].ID != id || (suffix != ".json" && len(inspect[0].Runs) != 1) {
				t.Fatalf("unexpected inspect result: %+v", inspect)
			}
			for i := 0; i < 2; i++ {
				rows := v3OK(t, root, "history", args...).Audit.Plans
				if len(rows) != 1 || rows[0].ID != id || len(rows[0].Runs) != len(inspect[0].Runs) {
					t.Fatalf("history disagrees with inspect on query %d: %+v", i+1, rows)
				}
			}
			if err := os.Remove(s.planPath(id)); err != nil {
				t.Fatal(err)
			}
			if rows := v3OK(t, root, "history").Audit.Plans; len(rows) != 0 {
				t.Fatalf("listed absent plan: %+v", rows)
			}
		})
	}
}
