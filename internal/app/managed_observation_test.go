package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/mkcert/internal/managed"
)

func TestObservationWindow(t *testing.T) {
	for _, tc := range []struct {
		name, pattern                     string
		minimum, allowed, count, failures int
		wantErr                           bool
	}{
		{"middle outage", "++--++", 4, 1, 4, 2, true},
		{"impossible", "+-++++", 6, 2, 2, 1, true},
		{"transient", "+-+-++", 4, 1, 6, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				policy := managed.ObservationPolicy{Duration: "60s", Interval: "10s", MinimumSuccesses: tc.minimum, MaximumConsecutiveFailures: tc.allowed}
				result := observationResult{}
				n := 0
				start := time.Now()
				err := observeStage(t.Context(), policy, &result, func() error {
					n++
					if tc.pattern[n-1] == '-' {
						return errors.New("TLS down")
					}
					return nil
				})
				if (err != nil) != tc.wantErr || n != tc.count || result.Failures != tc.failures || result.Successes != n-tc.failures || time.Since(start) != time.Duration(n)*10*time.Second {
					t.Fatal(result, n, err)
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		policy := managed.ObservationPolicy{Duration: "5s", Interval: "1s", MinimumSuccesses: 4}
		var result observationResult
		err := observeStage(t.Context(), policy, &result, func() error { time.Sleep(3 * time.Second); return nil })
		if err == nil || result.Missed != 1 || result.Successes != 1 {
			t.Fatal(err, result)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := observeStage(ctx, policy, &result, func() error { t.Fatal("probe after cancellation"); return nil }); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestV9StageSamples(t *testing.T) {
	dir := t.TempDir()
	root, path := filepath.Join(dir, "state"), filepath.Join(dir, "project.json")
	cfg := policyFixture()
	stage := &cfg.Rollout.Stages[0]
	stage.Observe = ""
	stage.Observation = &managed.ObservationPolicy{Duration: "1s", Interval: "500ms", MinimumSuccesses: 2}
	if _, err := prepareManagedProject(cfg, path, "dev"); err == nil {
		t.Fatal("observation accepted in v8")
	}
	cfg.Version = 9
	stage.Observe = "1s"
	if _, err := prepareManagedProject(cfg, path, "dev"); err == nil {
		t.Fatal("ambiguous policy")
	}
	stage.Observe = ""
	stage.Observation.MinimumSuccesses = 3
	if _, err := prepareManagedProject(cfg, path, "dev"); err == nil {
		t.Fatal("impossible policy")
	}
	stage.Observation.MinimumSuccesses = 2
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	v3OK(t, root, "init", "--ecdsa")
	v3OK(t, root, "register", "--config", path)
	id := v3OK(t, root, "plan").PlanID
	v3OK(t, root, "apply", "--plan", id)
	runs := v3OK(t, root, "inspect", "--plan", id).Audit.Plans[0].Stages
	if len(runs) != 2 || runs[0].Observation == nil || runs[0].Observation.Successes != 2 || runs[0].Status != "verified" {
		t.Fatal(runs)
	}
}
