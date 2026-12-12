package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"filippo.io/mkcert/internal/fileio"
)

const (
	watchRetention    = 7 * 24 * time.Hour
	watchEventLimit   = 4096
	watchJournalLimit = 8 << 20
)

type watchCheckpoint struct {
	Ref      string       `json:"snapshot"`
	Failures int          `json:"failures"`
	Next     time.Time    `json:"next"`
	Apply    bool         `json:"apply"`
	Live     bool         `json:"live"`
	Seen     []watchEvent `json:"seen"`
}

type watchJournal struct {
	dirty    bool
	path     string
	Version  int                        `json:"schema_version"`
	Sequence uint64                     `json:"sequence"`
	Projects map[string]watchCheckpoint `json:"projects"`
	Events   []watchEvent               `json:"events"`
}

func (s managedStore) loadWatchJournal() (*watchJournal, error) {
	path := filepath.Join(s.dir, "watch.json")
	j := &watchJournal{path: path}
	if err := readStrictJSONFile(path, watchJournalLimit, j); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &watchJournal{path: path, Version: 1, Projects: map[string]watchCheckpoint{}}, nil
		}
		return nil, err
	}
	if j.Version != 1 || j.Projects == nil || len(j.Events) > watchEventLimit || uint64(len(j.Events)) > j.Sequence {
		return nil, fmt.Errorf("invalid watch journal")
	}
	for i, e := range j.Events {
		if e.CA != filepath.Base(s.dir) || e.Version != 1 || e.At.IsZero() || !operationID.MatchString(e.ID) || e.Sequence != j.Sequence-uint64(len(j.Events)-1-i) {
			return nil, fmt.Errorf("invalid watch event sequence")
		}
	}
	for id, p := range j.Projects {
		if !managedID.MatchString(id) || !managedFingerprint(p.Ref) || p.Failures < 0 || p.Failures > 10 {
			return nil, fmt.Errorf("invalid watch checkpoint")
		}
	}
	return j, nil
}

func (j *watchJournal) restore(slot *watchSchedule, c managedCommand) {
	p, ok := j.Projects[slot.id]
	if !ok || p.Ref != slot.ref || p.Apply != c.apply || p.Live != c.live {
		return
	}
	// Always inspect the actual snapshot and certificates on startup. Only
	// carry forward suppression and the exponent for the next failed attempt.
	slot.failures = p.Failures
	slot.seen = map[watchEvent]bool{}
	for _, e := range p.Seen {
		slot.seen[e] = true
	}
}

func (j *watchJournal) checkpoint(slot *watchSchedule, c managedCommand, changed bool) {
	if old, ok := j.Projects[slot.id]; ok && !changed && old.Ref == slot.ref && old.Failures == min(slot.failures, 10) && old.Live == c.live && old.Apply == c.apply {
		return
	}
	j.dirty = true
	p := watchCheckpoint{Ref: slot.ref, Next: slot.next, Failures: min(slot.failures, 10), Apply: c.apply, Live: c.live}
	for e := range slot.seen {
		p.Seen = append(p.Seen, e)
	}
	j.Projects[slot.id] = p
}

// Publish the cursor and its observations in the same atomic replacement.
// Subscribers can replay a committed batch even if the stdout pipe breaks.
func (q *watchScheduler) emit(out *json.Encoder, events []watchEvent) error {
	if j := q.journal; j != nil {
		cutoff := time.Now().UTC().Add(-watchRetention)
		if len(events) == 0 && !j.dirty && (len(j.Events) == 0 || !j.Events[0].At.Before(cutoff)) {
			return nil
		}
		for i := range events {
			if j.Sequence == ^uint64(0) {
				return fmt.Errorf("watch sequence exhausted")
			}
			j.Sequence++
			events[i].ID, events[i].Sequence = newOperationID(), j.Sequence
		}
		j.Events = append(j.Events, events...)
		for len(j.Events) > 0 && (len(j.Events) > watchEventLimit || j.Events[0].At.Before(cutoff)) {
			j.Events = j.Events[1:]
		}
		for {
			data, err := json.Marshal(j)
			if err != nil {
				return err
			}
			if len(data)+1 <= watchJournalLimit {
				if err := fileio.WriteFiles([]fileio.Output{{Path: j.path, Data: append(data, '\n'), Mode: 0600}}); err != nil {
					return err
				}
				j.dirty = false
				break
			}
			if len(j.Events) < 2 {
				return fmt.Errorf("watch checkpoints exceed journal limit")
			}
			j.Events = j.Events[len(j.Events)/2:]
		}
	}
	for _, e := range events {
		if err := out.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

func (c managedCommand) replay(ctx context.Context, out io.Writer) error {
	s, err := openManagedStore(c.root, c.authority, false)
	if err != nil {
		return err
	}
	a, err := s.loadIndex()
	if err != nil {
		return err
	}
	if a.Version != 3 {
		return fmt.Errorf("events requires v3 state")
	}
	var cursor uint64
	if c.cursor != "" {
		cursor, err = strconv.ParseUint(c.cursor, 10, 64)
		if err != nil {
			return fmt.Errorf("expected a numeric event cursor")
		}
	}
	strict := c.cursor != ""
	since := time.Now().UTC().Add(-c.since)
	enc := json.NewEncoder(out)
	var last os.FileInfo
	for ctx.Err() == nil {
		info, err := os.Lstat(filepath.Join(s.dir, "watch.json"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if last == nil || info == nil || !os.SameFile(last, info) || !last.ModTime().Equal(info.ModTime()) {
			j, err := s.loadWatchJournal()
			if err != nil {
				return err
			}
			last = info
			cutoff := time.Now().UTC().Add(-watchRetention)
			if strict && cursor > j.Sequence {
				return fmt.Errorf("cursor exceeds latest watch sequence")
			}
			for _, e := range j.Events {
				if e.Sequence <= cursor || e.At.Before(cutoff) {
					continue
				}
				if strict && e.Sequence != cursor+1 {
					return fmt.Errorf("event cursor expired; oldest available sequence is %d", e.Sequence)
				}
				cursor = e.Sequence
				if c.project != "" && e.Project != c.project || c.since > 0 && e.At.Before(since) {
					continue
				}
				if err := enc.Encode(e); err != nil {
					return err
				}
			}
			if strict && cursor < j.Sequence {
				return fmt.Errorf("event cursor expired")
			}
			cursor, strict = j.Sequence, true
		}
		if !c.follow {
			return nil
		}
		if waitForWatch(ctx, time.Now().Add(time.Second)) != nil {
			return nil
		}
	}
	return nil
}
