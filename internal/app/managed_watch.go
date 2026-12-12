package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
)

// Keep the wire type independent of reports: no raw errors, paths, PEMs or endpoint names.
type watchEvent struct {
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
	encoder := json.NewEncoder(out)
	schedule := map[string]*watchSchedule{}
	failures := 0
	for ctx.Err() == nil {
		if docker != nil {
			s.docker = &managedDocker{run: docker}
		}
		now := time.Now().UTC()
		results, err := s.watchPass(ctx, compose, c, now, schedule)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if errors.Is(err, errWatchScope) {
				return err
			}
			failures++
			if failures == 1 {
				if writeErr := encoder.Encode(watchEvent{Version: 1, At: now, CA: c.authority, Event: "authority.failed", Status: "failed", Reason: "state_unavailable"}); writeErr != nil {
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
		// An implicit single-project selection must not follow a different project after unregister.
		if !c.allProjects && c.project == "" {
			for id := range results {
				c.project = id
			}
		}
		if failures != 0 {
			if err := encoder.Encode(watchEvent{Version: 1, At: now, CA: c.authority, Event: "authority.recovered", Status: "ready"}); err != nil {
				return err
			}
			failures = 0
		}
		next, err := c.publishWatch(encoder, schedule, results, time.Now().UTC())
		if err != nil {
			return err
		}
		if c.once {
			return nil
		}
		if waitForWatch(ctx, next) != nil {
			return nil
		}
	}
	return nil
}

var errWatchScope = errors.New("invalid watch scope")

// A nil result means the project is still scheduled. Missing IDs were unregistered.
// Release all authority and project locks before writing to a potentially slow pipe.
func (s managedStore) watchPass(ctx context.Context, run composeCommand, c managedCommand, now time.Time, schedule map[string]*watchSchedule) (map[string]*watchResult, error) {
	release, err := s.commandLock(ctx, c)
	if err != nil {
		return nil, err
	}
	defer release()
	a, err := s.loadIndex()
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: authority is not initialized", errWatchScope)
	}
	if err != nil {
		return nil, err
	}
	if a.Version != 3 {
		return nil, fmt.Errorf("%w: watch requires v3 state", errWatchScope)
	}
	if a.Migration != nil {
		s.ownerDir = a.Migration.Source
	}
	ids := slices.Sorted(maps.Keys(a.ProjectRefs))
	if !c.allProjects {
		id, err := selectManagedDeploymentProject(ids, c.project)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errWatchScope, err)
		}
		if a.ProjectRefs[id] == "" {
			return nil, fmt.Errorf("%w: project %q is not registered", errWatchScope, id)
		}
		ids = []string{id}
	}
	results := make(map[string]*watchResult, len(ids))
	var due []string
	for _, id := range ids {
		results[id] = nil
		if slot := schedule[id]; slot == nil || !now.Before(slot.next) {
			due = append(due, id)
		}
	}
	if len(due) == 0 {
		return results, nil
	}
	s.batch = newResourceIndex(a)
	workers := min(c.parallel, len(due))
	c.parallel /= workers
	rows := make([]watchResult, len(due))
	managed.ParallelJobs(ctx, len(due), workers, func(i int) {
		rows[i] = s.watchProject(ctx, run, c, due[i])
	})
	for i, id := range due {
		results[id] = &rows[i]
	}
	return results, ctx.Err()
}

func (c managedCommand) publishWatch(out *json.Encoder, schedule map[string]*watchSchedule, results map[string]*watchResult, now time.Time) (time.Time, error) {
	next := now.Add(c.interval)
	var failed, waiting, needed bool
	for id := range schedule {
		if _, ok := results[id]; !ok {
			delete(schedule, id)
			if err := out.Encode(watchEvent{Version: 1, At: now, CA: c.authority, Project: id, Event: "project.removed", Status: "removed"}); err != nil {
				return next, err
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(results)) {
		slot := schedule[id]
		if slot == nil {
			slot = &watchSchedule{}
			schedule[id] = slot
		}
		if row := results[id]; row != nil {
			seen := map[watchEvent]bool{}
			for _, event := range row.events {
				if !slot.seen[event] && !seen[event] {
					record := event
					record.Version, record.At, record.CA, record.Project = 1, now, c.authority, id
					if err := out.Encode(record); err != nil {
						return next, err
					}
				}
				seen[event] = true
			}
			slot.seen = seen
			slot.next = now.Add(c.interval)
			if row.failed {
				slot.failures++
				slot.next = now.Add(min(c.interval, retryDelay(slot.failures)))
			} else {
				slot.failures = 0
				if !row.due.IsZero() && row.due.Before(slot.next) {
					slot.next = row.due
				}
			}
			failed = failed || row.failed
			waiting = waiting || row.waiting
			needed = needed || row.needed
		}
		if slot.next.Before(next) {
			next = slot.next
		}
	}
	if c.once {
		switch {
		case failed:
			return next, errors.New("watch detected a failure or deployment drift")
		case waiting:
			return next, errManagedExternalVerificationRequired
		case needed:
			return next, errProjectNeedsIssuance
		}
	}
	return next, nil
}
