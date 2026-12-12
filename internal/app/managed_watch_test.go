package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/managed"
)

func watchOnce(t *testing.T, root string, run composeCommand, want error, args ...string) []watchEvent {
	t.Helper()
	cmd, err := parseManagedCommand(append([]string{"watch", "--state", root, "--ca", "dev", "--once", "--events", "jsonl"}, args...), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = cmd.run(&buf, run, nil)
	if !errors.Is(err, want) {
		t.Fatalf("watch: %v, want %v: %s", err, want, buf.String())
	}
	return decodeWatch(t, buf.String())
}

func decodeWatch(t *testing.T, data string) []watchEvent {
	t.Helper()
	var events []watchEvent
	for line := range strings.Lines(data) {
		var e watchEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil || e.CA != "dev" || e.Version != 1 || e.At.IsZero() || e.Status == "" || e.Event == "" {
			t.Fatalf("bad event: %s %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

func TestWatchIssuanceAndDrift(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	cfg := managed.Project{Version: 6, CA: "dev", ID: "app", FileTarget: "files", Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}}
	path := filepath.Join(dir, "project.json")
	save := func() {
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	save()
	before := v3OK(t, root, "status")
	events := watchOnce(t, root, nil, errProjectNeedsIssuance)
	if len(events) != 1 || events[0].Event != "certificate.due" || !reflect.DeepEqual(before, v3OK(t, root, "status")) {
		t.Fatal(events)
	}
	if _, err := os.Stat(filepath.Join(root, "authorities", "dev", "plans")); !os.IsNotExist(err) {
		t.Fatal("dry-run saved a plan")
	}
	events = watchOnce(t, root, nil, nil, "--all", "--apply", "--live")
	if len(events) != 3 || events[0].Event != "certificate.created" || events[0].Window.IsZero() || events[1].Plan == "" || events[2].Status != "verified" {
		t.Fatal(events)
	}
	cfg.Certificates[0].Names = []string{"app.localhost"}
	save()
	events = watchOnce(t, root, nil, nil, "--apply")
	if len(events) != 2 || events[0].Event != "certificate.renewed" || events[0].Reason != "san_changed" {
		t.Fatal(events)
	}
	manifest := filepath.Join(dir, "files", managedFileManifestName)
	if err := os.WriteFile(manifest, []byte("private-configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	before = v3OK(t, root, "status")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"managed", "watch", "--state", root, "--ca", "dev", "--once", "--live", "--apply"}, nil, &stdout, &stderr, "")
	if code != 1 || !strings.Contains(stdout.String(), "file_generation_mismatch") || strings.Contains(stdout.String(), dir) || strings.Contains(stdout.String(), "private-configuration") || !reflect.DeepEqual(before, v3OK(t, root, "status")) {
		t.Fatalf("drift: %d %s %s", code, stdout.String(), stderr.String())
	}
}

func TestWatchIndependentSchedule(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := managedCommand{interval: time.Hour, authority: "dev"}
	state := map[string]*watchSchedule{}
	q := watchScheduler{slots: state}
	var buf bytes.Buffer
	send := func(results map[string]*watchResult) time.Time {
		due := map[string]*watchResult{}
		for id, r := range results {
			if r == nil {
				continue
			}
			if state[id] == nil {
				state[id] = &watchSchedule{id: id, pos: -1}
			}
			due[id] = r
		}
		q.syncAt = now.Add(c.interval)
		err := c.publishWatch(json.NewEncoder(&buf), &q, due, nil, now)
		next := q.deadline()
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	good := &watchResult{events: []watchEvent{{Event: "certificate.checked", Status: "reuse"}}}
	good.earlier(now.Add(20 * time.Minute))
	good.earlier(now.Add(10 * time.Minute))
	bad := &watchResult{}
	bad.fail("lock_unavailable")
	results := map[string]*watchResult{"alpha": good, "beta": bad}
	if next := send(results); !next.Equal(now.Add(time.Second)) || !state["alpha"].next.Equal(now.Add(10*time.Minute)) {
		t.Fatal(next, state)
	}
	results["alpha"] = nil
	for i := 2; i <= 12; i++ {
		now = state["beta"].next
		send(results)
		if got := state["beta"].next.Sub(now); got != min(time.Second<<(i-1), 5*time.Minute) {
			t.Fatal(i, got)
		}
	}
	if len(decodeWatch(t, buf.String())) != 2 {
		t.Fatal("duplicated status events")
	}
	results["beta"] = good
	send(results)
	if state["beta"].failures != 0 || len(decodeWatch(t, buf.String())) != 3 {
		t.Fatal("missing recovery")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(waitForWatch(ctx, time.Now().Add(time.Hour)), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}

func TestWatchLiveTLS(t *testing.T) {
	dir := canonicalManagedTestDir(t, t.TempDir())
	root := filepath.Join(dir, "state")
	server, run := rollbackComposeFixture(t, filepath.Join(dir, "compose.yaml"))
	v3OK(t, root, "init", "--ecdsa")
	cfg := managed.Project{Version: 6, CA: "dev", ID: "web", Compose: "compose.yaml",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"127.0.0.1"}, ECDSA: true}},
		Targets:      []managed.Target{{ID: "proxy", Service: "web", Certificate: "web"}},
		Checks:       []managed.Check{{ID: "endpoint", Kind: "tls", Target: "proxy", Certificate: "web", Address: server.address}}}
	path := filepath.Join(dir, "web.json")
	deploy := func() {
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
		watchOnce(t, root, run, nil, "--apply", "--live")
	}
	deploy()
	previous := server.pair.Load()
	cfg.Certificates[0].Names = append(cfg.Certificates[0].Names, "localhost")
	deploy()
	server.pair.Store(previous)
	updates := server.updates.Load()
	changed := func(ctx context.Context, dir string, args ...string) ([]byte, error) {
		data, err := run(ctx, dir, args...)
		if slices.Contains(args, "config") {
			data = append(data, ' ')
		}
		return data, err
	}
	cmd, err := parseManagedCommand([]string{"watch", "--ca", "dev", "--state", root, "--live", "--once"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmd.run(&out, changed, nil); err == nil || !strings.Contains(out.String(), "certificate_mismatch") || !strings.Contains(out.String(), "compose_changed") || strings.Contains(out.String(), server.address) || server.updates.Load() != updates {
		t.Fatal(err, out.String())
	}
}

func TestWatchOptions(t *testing.T) {
	for _, args := range [][]string{{"--interval", "0s"}, {"--approval-timeout", "0"}, {"--all", "--project", "app"}, {"--require-external-tls"}, {"--events", "json"}, {"--resume-ready"}} {
		if _, err := parseManagedCommand(append([]string{"watch", "--state", "state", "--ca", "dev"}, args...), io.Discard); err == nil {
			t.Fatal(args)
		}
	}
}
