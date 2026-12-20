package consumer

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveSelection(t *testing.T) {
	old, next := &Generation{ID: "previous"}, &Generation{ID: "candidate"}
	for _, phase := range []string{"staged", "reverting"} {
		m := Manifest{Version: 1, Phase: phase, Active: old, Staged: next}
		if got, err := m.selected(); err != nil || got != next {
			t.Fatal(phase, got, err)
		}
		m.Staged = nil
		if got, err := m.selected(); err != nil || got != nil {
			t.Fatal("unexpected fallback", phase, got, err)
		}
	}
}

func TestRejectMixedGeneration(t *testing.T) {
	dir := t.TempDir()
	g := NewGeneration(strings.Repeat("a", 32), map[string]string{"api": "pin"})
	p := g.Certificates["api"]
	p.KeyFile = "../other/tls.key"
	g.Certificates["api"] = p
	data, err := json.Marshal(Manifest{Version: 1, Phase: "active", Active: g})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestName), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(dir, "api"); err == nil || !strings.Contains(err.Error(), "generation paths") {
		t.Fatal(err)
	}
}

type eventWriter func([]byte) (int, error)

func (w eventWriter) Write(b []byte) (int, error) { return w(b) }

func TestStreamRejectsInvalidIDBeforeFirstManifest(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var out bytes.Buffer
	err := Stream(ctx, &out, dir, "Bad-ID", time.Hour)
	if err == nil || !strings.Contains(err.Error(), "invalid certificate ID") || out.Len() != 0 {
		t.Fatalf("expected certificate ID error before polling, got %v, output %q", err, out.String())
	}
}

func TestStreamSwitchAndStop(t *testing.T) {
	dir := t.TempDir()
	publish := func(phase string) {
		if err := os.WriteFile(filepath.Join(dir, ManifestName), []byte(`{"schema_version":1,"phase":"`+phase+`"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	publish("inactive")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var events bytes.Buffer
	writer := eventWriter(func(b []byte) (int, error) {
		if events.Len() == 0 {
			publish("reverting")
		} else {
			cancel()
		}
		return events.Write(b)
	})
	if err := Stream(ctx, writer, dir, "api", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(events.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "inactive") || !strings.Contains(lines[1], "reverting") {
		t.Fatal(lines)
	}
}
