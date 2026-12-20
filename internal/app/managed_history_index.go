package app

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// The inventory comes from plans/, never from the cache. The first ID byte
// bounds rewrite costs, even when one project owns most of the plans.
type historyStamp struct {
	Plan, Legacy, Events          int64
	HasPlan, HasLegacy, HasEvents bool
}

func (stamp *historyStamp) record(suffix string, info os.FileInfo) {
	t := info.ModTime().UnixNano()
	switch suffix {
	case ".json":
		stamp.Plan, stamp.HasPlan = t, true
	case ".json.runs":
		stamp.Legacy, stamp.HasLegacy = t, true
	case ".json.events":
		stamp.Events, stamp.HasEvents = t, true
	}
}

type historyEntry struct {
	Stamp                       historyStamp
	Projects                    []string
	Kind, Phase, Action, Status string
	At                          time.Time
	Executed                    bool
	Chronological               bool
}
type historyShard map[string]historyEntry

func historySummary(p managedPlan, runs []planRun, stamp historyStamp) historyEntry {
	e := historyEntry{Stamp: stamp, Kind: p.Kind, Phase: p.Phase, Chronological: true}
	if p.Project != "" {
		e.Projects = []string{p.Project}
	}
	for _, m := range p.Members {
		e.Projects = append(e.Projects, m.Project)
	}
	if p.Created != nil {
		e.At = *p.Created
	}
	if len(runs) > 0 {
		last := runs[len(runs)-1]
		e.At, e.Executed, e.Action, e.Status = last.Started, true, last.Operation, last.Status
		if e.Status == "" {
			switch last.Reason {
			case "", "operator_requested":
				e.Status = "success"
			case "external_verification_required":
				e.Status = managedAwaitingExternal
			default:
				e.Status = "failed"
			}
		}
	}
	return e
}

func (s managedStore) historyCache() string { return filepath.Join(s.dir, "history-index") }

func readShard(path string) historyShard {
	var rows historyShard
	if readCAState(path, &rows) != nil || rows == nil {
		return historyShard{}
	}
	// Older summaries used append order, which can disagree with readRuns.
	for id, entry := range rows {
		if !entry.Chronological {
			delete(rows, id)
		}
	}
	return rows
}

// Cache failures cannot change deployment results. Under the exclusive history
// lock any missing or outdated entries are regenerated from the journal.
func (s managedStore) cacheExecution(p managedPlan, run *planRun, before historyStamp) {
	dir := s.historyCache()
	if checkFileDirectory(dir) != nil {
		return
	}
	path := filepath.Join(dir, p.ID[:2]+".json")
	unlock, err := lockCAState(path + ".lock")
	if err != nil {
		return
	}
	defer unlock()
	stamp := s.executionStamp(p.ID)
	if !stamp.HasPlan {
		return
	}
	rows := readShard(path)
	if run == nil {
		rows[p.ID] = historySummary(p, nil, stamp)
	} else {
		prior, ok := rows[p.ID]
		// Plan publication can change the plan timestamp independently of the runs.
		before.Plan = prior.Stamp.Plan
		if !ok || before != prior.Stamp || prior.Executed && !run.Started.After(prior.At) {
			// Let historyPage use readRuns' chronological ordering, including ties.
			delete(rows, p.ID)
		} else {
			rows[p.ID] = historySummary(p, []planRun{*run}, stamp)
		}
	}
	_ = writeCAState(path, rows)
}

func (s managedStore) executionStamp(id string) historyStamp {
	var stamp historyStamp
	for _, suffix := range []string{"", ".events", ".runs"} {
		info, err := os.Lstat(s.planPath(id) + suffix)
		if err == nil {
			stamp.record(".json"+suffix, info)
		} else if !os.IsNotExist(err) || suffix == "" {
			return historyStamp{}
		}
	}
	return stamp
}

type historyKey struct {
	ID       string
	At       time.Time
	Executed bool
}

func compareHistory(a, b historyKey) int {
	if a.Executed != b.Executed {
		if a.Executed {
			return -1
		}
		return 1
	}
	return cmp.Or(b.At.Compare(a.At), cmp.Compare(a.ID, b.ID))
}

type historyCursor struct {
	Last                       historyKey
	Project, Status, Operation string
	Since                      time.Duration
	Cutoff                     time.Time
}

func (c managedCommand) historyStart() (historyCursor, error) {
	start := historyCursor{Project: c.project, Status: c.status, Operation: c.operation, Since: c.since}
	if c.cursor == "" {
		if c.since > 0 {
			start.Cutoff = time.Now().UTC().Add(-c.since)
		}
		return start, nil
	}
	data, err := base64.RawURLEncoding.DecodeString(c.cursor)
	var saved historyCursor
	if err != nil || json.Unmarshal(data, &saved) != nil || !operationID.MatchString(saved.Last.ID) || saved.Project != c.project || saved.Status != c.status || saved.Operation != c.operation || saved.Since != c.since {
		return start, fmt.Errorf("invalid history cursor or changed filters")
	}
	return saved, nil
}

func (s managedStore) historyPage(c managedCommand) ([]managedPlan, string, error) {
	start, err := c.historyStart()
	if err != nil {
		return nil, "", err
	}
	entries, err := managedMaintenanceDir(filepath.Join(s.dir, "plans"))
	if err != nil {
		return nil, "", err
	}
	inventory := map[string]map[string]historyStamp{}
	for _, entry := range entries {
		name := entry.Name()
		if len(name) < 37 || !operationID.MatchString(name[:32]) {
			continue
		}
		id, suffix := name[:32], name[32:]
		if suffix != ".json" && suffix != ".json.runs" && suffix != ".json.events" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, "", err
		}
		bucket := inventory[id[:2]]
		if bucket == nil {
			bucket = map[string]historyStamp{}
			inventory[id[:2]] = bucket
		}
		stamp := bucket[id]
		stamp.record(suffix, info)
		bucket[id] = stamp
	}
	dir := s.historyCache()
	cache := checkFileDirectory(dir) == nil && os.MkdirAll(dir, 0700) == nil
	var keys []historyKey
	for prefix, bucket := range inventory {
		path := filepath.Join(dir, prefix+".json")
		rows := historyShard{}
		if cache {
			rows = readShard(path)
		}
		dirty := false
		for id, stamp := range bucket {
			if !stamp.HasPlan {
				continue
			}
			e, ok := rows[id]
			if !ok || e.Stamp != stamp {
				p, err := s.loadPlan(id)
				if err != nil {
					return nil, "", err
				}
				runs, err := s.readRuns(id)
				if err != nil {
					return nil, "", err
				}
				e = historySummary(p, runs, stamp)
				rows[id], dirty = e, true
			}
			if c.project != "" && !slices.Contains(e.Projects, c.project) || c.operation != "" && c.operation != e.Kind && c.operation != e.Action || c.status != "" && c.status != e.Status && c.status != e.Phase || e.At.Before(start.Cutoff) {
				continue
			}
			key := historyKey{id, e.At, e.Executed}
			if c.cursor == "" || compareHistory(key, start.Last) > 0 {
				keys = append(keys, key)
			}
		}
		if cache && dirty {
			_ = writeCAState(path, rows)
		}
	}
	slices.SortFunc(keys, compareHistory)
	next := ""
	if c.limit > 0 && len(keys) > c.limit {
		keys = keys[:c.limit]
		start.Last = keys[len(keys)-1]
		data, err := json.Marshal(start)
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(data)
	}
	plans := make([]managedPlan, 0, len(keys))
	for _, key := range keys {
		p, err := s.loadPlan(key.ID)
		if err != nil {
			return nil, "", err
		}
		plans = append(plans, p)
	}
	return plans, next, nil
}

// Prune holds the exclusive authority lock. Stale cache entries are ignored
// even when the cache is read-only or cleanup is interrupted.
func (s managedStore) dropHistoryEntry(id string) {
	dir := s.historyCache()
	if checkFileDirectory(dir) != nil {
		return
	}
	path := filepath.Join(dir, id[:2]+".json")
	rows := readShard(path)
	if _, ok := rows[id]; !ok {
		return
	}
	delete(rows, id)
	_ = writeCAState(path, rows)
}
