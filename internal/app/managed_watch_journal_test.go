package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/flock"
)

func TestWatchPersistReplay(t *testing.T) {
	root, s := auditFixture(t)
	first := watchOnce(t, root, nil, errProjectNeedsIssuance, "--persist", "--all")
	if len(first) != 1 || first[0].Sequence != 1 || first[0].ID == "" {
		t.Fatal(first)
	}
	if dup := watchOnce(t, root, nil, errProjectNeedsIssuance, "--persist", "--all"); len(dup) != 0 {
		t.Fatal("duplicate", dup)
	}
	created := watchOnce(t, root, nil, nil, "--apply", "--persist", "--all")
	if len(created) != 2 || created[0].Sequence != 2 || created[1].Event != "deployment.applied" {
		t.Fatal(created)
	}
	again := watchOnce(t, root, nil, nil, "--apply", "--persist", "--all")
	if len(again) != 1 || again[0].Event != "certificate.checked" || again[0].Plan != created[1].Plan {
		t.Fatal(again)
	}
	if len(v3OK(t, root, "history").Audit.Plans) != 1 {
		t.Fatal("duplicate deployment")
	}
	c := managedCommand{action: "events", root: root, authority: "dev", project: "app", cursor: "1", since: 24 * time.Hour}
	var buf bytes.Buffer
	if err := c.replay(t.Context(), &buf); err != nil {
		t.Fatal(err)
	}
	rows := decodeWatch(t, buf.String())
	if len(rows) != 3 || rows[0] != created[0] || rows[2] != again[0] {
		t.Fatal(rows)
	}
	c.cursor = "4"
	c.follow = true
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	j, err := s.loadWatchJournal()
	if err != nil {
		t.Fatal(err)
	}
	q := watchScheduler{journal: j}
	if err := q.emit(json.NewEncoder(io.Discard), []watchEvent{{Version: 1, At: time.Now().UTC(), Event: "project.failed", Status: "failed", Project: "app", CA: "dev"}}); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := c.replay(ctx, watchSink(func(data []byte) (int, error) { cancel(); return buf.Write(data) })); err != nil {
		t.Fatal(err)
	}
	if got := decodeWatch(t, buf.String()); len(got) != 1 || got[0].Sequence != 5 {
		t.Fatal(got)
	}
	lock := flock.New(filepath.Join(s.dir, "watch.lock"))
	if ok, err := lock.TryLock(); !ok || err != nil {
		t.Fatal(err)
	}
	defer lock.Unlock()
	if err := (managedCommand{root: root, authority: "dev", persist: true, once: true}).watch(t.Context(), io.Discard, nil, nil); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatal(err)
	}
}

type watchSink func([]byte) (int, error)

func (w watchSink) Write(data []byte) (int, error) { return w(data) }

func TestWatchRetentionAndBrokenPipe(t *testing.T) {
	root, s := auditFixture(t)
	j, err := s.loadWatchJournal()
	if err != nil {
		t.Fatal(err)
	}
	q := watchScheduler{journal: j}
	events := make([]watchEvent, watchEventLimit+2)
	for i := range events {
		events[i] = watchEvent{Version: 1, At: time.Now().UTC(), CA: "dev", Event: "authority.failed", Status: "failed"}
	}
	events[2].At = time.Now().Add(-8 * 24 * time.Hour)
	err = q.emit(json.NewEncoder(watchSink(func([]byte) (int, error) { return 0, io.ErrClosedPipe })), events)
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	saved, err := s.loadWatchJournal()
	if err != nil || len(saved.Events) != watchEventLimit-1 || saved.Events[0].Sequence != 4 {
		t.Fatal("retention or persistence failed", err)
	}
	c := managedCommand{root: root, authority: "dev", cursor: "1"}
	if err := c.replay(t.Context(), io.Discard); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatal(err)
	}
	c.cursor = strconv.FormatUint(saved.Sequence-1, 10)
	var buf bytes.Buffer
	if err := c.replay(t.Context(), &buf); err != nil || len(decodeWatch(t, buf.String())) != 1 {
		t.Fatal(err)
	}
	if err := os.WriteFile(j.path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadWatchJournal(); err == nil {
		t.Fatal("accepted broken checkpoint")
	}
}
