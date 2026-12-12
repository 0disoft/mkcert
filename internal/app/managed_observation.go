package app

import (
	"context"
	"fmt"
	"time"

	"filippo.io/mkcert/internal/managed"
)

type observationResult struct {
	Successes         int `json:"successes"`
	Failures          int `json:"failures"`
	Missed            int `json:"missed"`
	LongestFailureRun int `json:"longest_failure_run"`
}

type sampleSchedule struct {
	duration, interval time.Duration
	count              int
}

func observationSchedule(p managed.ObservationPolicy) (sampleSchedule, error) {
	duration, err := time.ParseDuration(p.Duration)
	interval, err2 := time.ParseDuration(p.Interval)
	if err != nil || err2 != nil || interval <= 0 || duration < interval {
		return sampleSchedule{}, fmt.Errorf("expected positive interval no longer than observation duration")
	}
	// Include the final boundary even for a partial interval.
	n := 1 + (duration-1)/interval
	if n > 10000 || p.MinimumSuccesses < 1 || int64(p.MinimumSuccesses) > int64(n) || p.MaximumConsecutiveFailures < 0 {
		return sampleSchedule{}, fmt.Errorf("observation requires at most 10000 samples, attainable minimum_successes and nonnegative maximum_consecutive_failures")
	}
	return sampleSchedule{duration, interval, int(n)}, nil
}

// Keep samples anchored to the start. Slow probes cannot generate a burst of
// successful checks for time slots that passed while the probe was running.
func observeStage(ctx context.Context, policy managed.ObservationPolicy, result *observationResult, probe func() error) error {
	schedule, err := observationSchedule(policy)
	if err != nil {
		return err
	}
	start := time.Now()
	consecutive := 0
	for i := 1; i <= schedule.count; i++ {
		offset := schedule.duration
		if i < schedule.count {
			offset = time.Duration(i) * schedule.interval
		}
		deadline := start.Add(offset)
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Since(deadline) >= schedule.interval {
			result.Missed++
			err = fmt.Errorf("missed observation interval")
		} else {
			err = probe()
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if err == nil {
			result.Successes++
			consecutive = 0
		} else {
			result.Failures++
			consecutive++
			result.LongestFailureRun = max(result.LongestFailureRun, consecutive)
			if consecutive > policy.MaximumConsecutiveFailures {
				return fmt.Errorf("observation failed %d consecutive times: %w", consecutive, err)
			}
			if result.Successes+schedule.count-i < policy.MinimumSuccesses {
				return fmt.Errorf("minimum of %d successful observations is unreachable: %w", policy.MinimumSuccesses, err)
			}
		}
	}
	return nil
}
