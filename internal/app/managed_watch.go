package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gofrs/flock"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

// Keep the wire type independent of reports: no raw errors, paths, PEMs or endpoint names.
type watchEvent struct {
	Sequence uint64 `json:"sequence,omitempty"`
	ID       string `json:"event_id,omitempty"`
	executionResult
	Version     int       `json:"schema_version"`
	At          time.Time `json:"timestamp"`
	CA          string    `json:"ca_id"`
	Project     string    `json:"project_id,omitempty"`
	Plan        string    `json:"plan_id,omitempty"`
	Deployment  string    `json:"deployment_id,omitempty"`
	Certificate string    `json:"certificate_id,omitempty"`
	Check       string    `json:"check_id,omitempty"`
	Event       string    `json:"event"`
	Status      string    `json:"status"`
	Reason      string    `json:"reason_code,omitempty"`
	Window      time.Time `json:"renewal_window_start,omitzero"`
}

type watchResult struct {
	ref                     string
	events                  []watchEvent
	failed, waiting, needed bool
	due                     time.Time
}

func (r *watchResult) earlier(t time.Time) {
	if !t.IsZero() && (r.due.IsZero() || t.Before(r.due)) {
		r.due = t
	}
}

func (r *watchResult) fail(reason string) {
	r.failed = true
	r.events = append(r.events, watchEvent{Event: "project.failed", Status: "failed", Reason: reason})
}

type watchSchedule struct {
	id, ref  string
	pos      int
	next     time.Time
	failures int
	seen     map[watchEvent]bool
}

func retryDelay(failures int) time.Duration {
	return min(5*time.Minute, time.Second<<min(failures-1, 9))
}

// All deadlines use wall time so a suspended machine can catch up after wake.
// Recheck the wall clock even if the monotonic clock stopped during sleep.
func waitForWatch(ctx context.Context, deadline time.Time) error {
	for {
		remaining := deadline.Sub(time.Now().UTC())
		if remaining <= 0 {
			return ctx.Err()
		}
		timer := time.NewTimer(min(remaining, 30*time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (c managedCommand) watch(ctx context.Context, out io.Writer, compose, docker composeCommand) error {
	s, err := openManagedStore(c.root, c.authority, false)
	if err != nil {
		return err
	}
	var q watchScheduler
	if !c.once || c.persist {
		path := filepath.Join(s.dir, "watch.lock")
		if err := fileio.ValidateOutput(path); err != nil {
			return err
		}
		lock := flock.New(path, flock.SetPermissions(0600))
		ok, err := lock.TryLock()
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("a watcher is already running for this authority")
		}
		defer lock.Unlock()
	}
	if c.persist {
		q.journal, err = s.loadWatchJournal()
		if err != nil {
			return err
		}
	}
	encoder := json.NewEncoder(out)
	failures := 0
	for ctx.Err() == nil {
		if docker != nil {
			s.docker = &managedDocker{run: docker}
		}
		now := time.Now().UTC()
		results, removed, err := s.watchPass(ctx, compose, &c, now, &q)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if errors.Is(err, errWatchScope) {
				return err
			}
			failures++
			if failures == 1 {
				if writeErr := q.emit(encoder, []watchEvent{{Version: 1, At: now, CA: c.authority, Event: "authority.failed", Status: "failed", Reason: "state_unavailable"}}); writeErr != nil {
					return writeErr
				}
			}
			if c.once {
				return fmt.Errorf("managed authority unavailable")
			}
			if waitForWatch(ctx, time.Now().UTC().Add(min(c.interval, retryDelay(failures)))) != nil {
				return nil
			}
			continue
		}
		var events []watchEvent
		if failures != 0 {
			events = append(events, watchEvent{Version: 1, At: now, CA: c.authority, Event: "authority.recovered", Status: "ready"})
			failures = 0
		}
		slices.Sort(removed)
		for _, id := range removed {
			events = append(events, watchEvent{Version: 1, At: now, CA: c.authority, Project: id, Event: "project.removed", Status: "removed"})
			if q.journal != nil {
				delete(q.journal.Projects, id)
			}
		}
		if err := c.publishWatch(encoder, &q, results, events, time.Now().UTC()); err != nil {
			return err
		}
		if c.once || waitForWatch(ctx, q.deadline()) != nil {
			return nil
		}
	}
	return nil
}

var errWatchScope = errors.New("invalid watch scope")

// Release all authority and project locks before writing to a potentially slow pipe.
func (s managedStore) watchPass(ctx context.Context, run composeCommand, c *managedCommand, now time.Time, q *watchScheduler) (map[string]*watchResult, []string, error) {
	release, err := s.commandLock(ctx, *c)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	a, err := q.index.load(s, !now.Before(q.syncAt))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: authority is not initialized", errWatchScope)
	}
	if err != nil {
		return nil, nil, err
	}
	if a.Version != 3 {
		return nil, nil, fmt.Errorf("%w: watch requires v3 state", errWatchScope)
	}
	if a.Migration != nil {
		s.ownerDir = a.Migration.Source
	}
	removed, err := q.sync(a, c, now)
	if err != nil {
		return nil, nil, err
	}
	due := q.due(now)
	if len(due) == 0 {
		return nil, removed, nil
	}
	s.batch = q.claims
	workers := min(c.parallel, len(due))
	job := *c
	job.parallel /= workers
	rows := make([]watchResult, len(due))
	managed.ParallelJobs(ctx, len(due), workers, func(i int) { rows[i] = s.watchProject(ctx, run, job, due[i], &q.index) })
	results := make(map[string]*watchResult, len(due))
	for i, id := range due {
		results[id] = &rows[i]
	}
	return results, removed, ctx.Err()
}

func (c managedCommand) publishWatch(out *json.Encoder, q *watchScheduler, results map[string]*watchResult, events []watchEvent, now time.Time) error {
	var failed, waiting, needed bool
	for _, id := range slices.Sorted(maps.Keys(results)) {
		row, slot := results[id], q.slots[id]
		seen := map[watchEvent]bool{}
		for _, event := range row.events {
			if !slot.seen[event] && !seen[event] {
				record := event
				record.Version, record.At, record.CA, record.Project = 1, now, c.authority, id
				events = append(events, record)
			}
			seen[event] = true
		}
		changed := !maps.Equal(slot.seen, seen)
		slot.seen = seen
		slot.reschedule(row, now, c.interval)
		q.enqueue(slot)
		if q.journal != nil {
			q.journal.checkpoint(slot, c, changed)
		}
		failed = failed || row.failed
		waiting = waiting || row.waiting
		needed = needed || row.needed
	}
	if len(results) > 0 || len(events) > 0 {
		if err := q.emit(out, events); err != nil {
			return err
		}
	}
	if c.once {
		switch {
		case failed:
			return errors.New("watch detected a failure or deployment drift")
		case waiting:
			return errManagedExternalVerificationRequired
		case needed:
			return errProjectNeedsIssuance
		}
	}
	return nil
}
