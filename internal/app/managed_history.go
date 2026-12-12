package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/mkcert/internal/managed"
)

func historyAge(value string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(value, "d"); ok {
		n, err := strconv.ParseUint(days, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("expected a positive number of days")
		}
		value = strconv.FormatUint(n*24, 10) + "h"
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("expected a positive duration such as 90d or 24h")
	}
	return d, nil
}

type historyRow struct {
	Kind     string    `json:"kind"`
	Project  string    `json:"project_id,omitempty"`
	ID       string    `json:"id"`
	Modified time.Time `json:"modified_at"`
	Bytes    int64     `json:"bytes"`
	Status   string    `json:"status"`
	Reason   string    `json:"reason_code"`
	path     string
	info     os.FileInfo
	runs     os.FileInfo
	events   []os.FileInfo
}

// Unregister inspects past Compose mounts through their plans. Keep that
// provenance until ordinary artifact pruning has removed the directories.
func (s managedStore) needsComposeHistory(p managedPlan) (bool, error) {
	for _, d := range []*managed.Deployment{p.Previous, p.Deployment, p.Overlap} {
		if d == nil || d.ComposeFile == "" {
			continue
		}
		for _, id := range deploymentArtifacts(d) {
			if _, err := os.Lstat(s.artifact(id)); err == nil {
				return true, nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return false, err
			}
		}
	}
	return false, nil
}

// commandLock holds the exclusive authority lock across discovery and removal.
// Never recurse into unknown entries or delete a snapshot by filename alone.
func (s managedStore) pruneHistory(ctx context.Context, a managed.Authority, c managedCommand, report *managedReport) error {
	if a.Version != 3 {
		return fmt.Errorf("history pruning requires v3 state")
	}
	result := &managedPruneReport{Mode: "preview", Artifacts: []managedPruneRow{}}
	report.Prune = result
	if c.apply {
		result.Mode = "apply"
	}
	plans, err := s.maintenancePlans()
	if err != nil {
		return err
	}
	protected := make(map[string]bool)
	if _, err := protectedRecords(a, plans, protected); err != nil {
		return err
	}
	add := func(kind, project, id, path, reason string) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected regular history file %q", path)
		}
		result.History = append(result.History, historyRow{Kind: kind, Project: project, ID: id, Modified: info.ModTime().UTC(), Bytes: info.Size(), Status: "kept", Reason: reason, path: path, info: info})
		return nil
	}
	for _, p := range plans {
		if err := ctx.Err(); err != nil {
			return err
		}
		reason := ""
		if protected[p.ID] {
			reason = "recoverable_plan"
		} else if needed, err := s.needsComposeHistory(p); err != nil {
			return err
		} else if needed {
			reason = "compose_provenance"
		}
		if err := add("plan", p.Project, p.ID, s.planPath(p.ID), reason); err != nil {
			return err
		}
		row := &result.History[len(result.History)-1]
		entries, err := managedMaintenanceDir(row.path + ".events")
		if err != nil {
			return err
		}
		if _, err := s.readRuns(p.ID); err != nil {
			return err
		}
		if entries != nil {
			row.events = make([]os.FileInfo, 0, len(entries))
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			row.events = append(row.events, info)
			row.Bytes += info.Size()
			if info.ModTime().After(row.Modified) {
				row.Modified = info.ModTime().UTC()
			}
		}
		if info, err := os.Lstat(row.path + ".runs"); err == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("expected regular plan audit file")
			}
			row.runs = info
			row.Bytes += info.Size()
			if info.ModTime().After(row.Modified) {
				row.Modified = info.ModTime().UTC()
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	base := filepath.Join(s.dir, "projects")
	dirs, err := managedMaintenanceDir(base)
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		id := dir.Name()
		if !dir.IsDir() || !managedID.MatchString(id) {
			continue
		}
		files, err := managedMaintenanceDir(filepath.Join(base, id))
		if err != nil {
			return err
		}
		for _, f := range files {
			if err := ctx.Err(); err != nil {
				return err
			}
			hash, ok := strings.CutSuffix(f.Name(), ".json")
			if !ok || !managedFingerprint(hash) || !f.Type().IsRegular() {
				continue
			}
			reason := ""
			if a.ProjectRefs[id] == hash {
				reason = "active_snapshot"
			} else if _, err := s.readSlot(id, hash); err != nil {
				return err
			}
			if err := add("snapshot", id, hash, s.projectSnapshot(id, hash), reason); err != nil {
				return err
			}
		}
	}
	rows := result.History
	slices.SortFunc(rows, func(x, y historyRow) int {
		return cmp.Or(cmp.Compare(x.Project, y.Project), cmp.Compare(x.Kind, y.Kind), y.Modified.Compare(x.Modified), cmp.Compare(x.ID, y.ID))
	})
	cutoff := time.Now().Add(-c.olderThan)
	rank := 0
	for i := range rows {
		row := &rows[i]
		if i == 0 || rows[i-1].Project != row.Project || rows[i-1].Kind != row.Kind {
			rank = 0
		}
		rank++
		switch {
		case row.Reason != "":
		case rank <= c.keepGenerations:
			row.Reason = "retained_generation"
		case c.olderThan > 0 && !row.Modified.Before(cutoff):
			row.Reason = "too_recent"
		default:
			row.Status, row.Reason = "eligible", "unreferenced"
			result.Reclaimable += row.Bytes
		}
	}
	if !c.apply {
		return ctx.Err()
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for i := range rows {
		row := &rows[i]
		if row.Status != "eligible" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := row.remove(root); err != nil {
			row.Status, row.Reason = "failed", "removal_failed"
			return fmt.Errorf("remove %s %q: %w", row.Kind, row.ID, err)
		}
		if row.Kind == "plan" {
			s.dropHistoryEntry(row.ID)
		}
		row.Status = "removed"
		result.Removed += row.Bytes
	}
	return nil
}

func (row historyRow) remove(root *os.Root) error {
	path, err := filepath.Rel(root.Name(), row.path)
	if err != nil {
		return err
	}
	info, err := root.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(info, row.info) || info.Size() != row.info.Size() || !info.ModTime().Equal(row.info.ModTime()) {
		return fmt.Errorf("history file changed during inspection")
	}
	if row.events != nil {
		dir := path + ".events"
		for _, event := range row.events {
			current, err := root.Lstat(filepath.Join(dir, event.Name()))
			if err != nil {
				return err
			}
			if !os.SameFile(current, event) || current.Size() != event.Size() || !current.ModTime().Equal(event.ModTime()) {
				return fmt.Errorf("audit event changed during inspection")
			}
		}
		for _, event := range row.events {
			if err := root.Remove(filepath.Join(dir, event.Name())); err != nil {
				return err
			}
		}
		if err := root.Remove(dir); err != nil {
			return err
		}
	}
	if row.runs != nil {
		audit, err := root.Lstat(path + ".runs")
		if err != nil {
			return err
		}
		if !os.SameFile(audit, row.runs) || audit.Size() != row.runs.Size() || !audit.ModTime().Equal(row.runs.ModTime()) {
			return fmt.Errorf("plan audit changed during inspection")
		}
		if err := root.Remove(path + ".runs"); err != nil {
			return err
		}
	}
	return root.Remove(path)
}
