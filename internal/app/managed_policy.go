package app

import (
	"fmt"
	"time"

	"filippo.io/mkcert/internal/managed"
)

func (p managedPlan) validPolicies() bool {
	if p.Policy == nil && p.Approval == nil {
		return len(p.Stages) == 0
	}
	if p.Kind != "deploy" || p.Version != 3 || p.Approval != nil && !p.External {
		return false
	}
	if p.Policy == nil {
		return len(p.Stages) == 0
	}
	if len(p.Policy.Stages) == 0 {
		return false
	}
	if p.Deployment == nil {
		return p.Rollout == nil && len(p.Stages) == 0
	}
	if p.Rollout == nil {
		return false
	}
	// Stored plans bind the original project version through its manifest digest.
	cfg := managed.Project{Version: 9, Rollout: p.Policy}
	for _, id := range p.Deployment.DestinationIDs() {
		cfg.Deployments = append(cfg.Deployments, managed.Destination{ID: id})
	}
	return validatePolicies(cfg) == nil
}

func validatePolicies(cfg managed.Project) error {
	if p := cfg.Rollout; p != nil {
		invalid := func(id, msg string) error {
			return managedManifestIssue("rollout", id, fmt.Errorf("rollout %q: %s", id, msg))
		}
		if len(cfg.Deployments) < 2 || len(p.Stages) == 0 || (p.OnFailure != "rollback_stage" && p.OnFailure != "rollback_all") {
			return invalid("", "expected multiple destinations, stages and rollback_stage or rollback_all")
		}
		remaining := map[string]bool{}
		for _, d := range cfg.Deployments {
			remaining[d.ID] = true
		}
		ids := map[string]bool{}
		for i, stage := range p.Stages {
			if !managedID.MatchString(stage.ID) || ids[stage.ID] || len(stage.Deployments) == 0 || i == 0 && stage.RequirePreviousHealthy {
				return invalid(stage.ID, "invalid stage, duplicate ID or missing predecessor")
			}
			ids[stage.ID] = true
			if stage.Observation != nil {
				if cfg.Version != 9 || stage.Observe != "" {
					return invalid(stage.ID, "observation requires schema 9 and cannot be combined with observe")
				}
				if _, err := observationSchedule(*stage.Observation); err != nil {
					return invalid(stage.ID, err.Error())
				}
			}
			if stage.Observe != "" {
				d, err := time.ParseDuration(stage.Observe)
				if err != nil || d <= 0 {
					return invalid(stage.ID, "observe must be a positive duration")
				}
			}
			for _, id := range stage.Deployments {
				if !remaining[id] {
					return invalid(stage.ID, "unknown or repeated destination "+id)
				}
				delete(remaining, id)
			}
		}
		if len(remaining) > 0 {
			return invalid("", "each deployment must occur exactly once")
		}
	}
	if p := cfg.Approval; p != nil {
		invalid := func(id, msg string) error {
			return managedManifestIssue("approval", id, fmt.Errorf("approval %q: %s", id, msg))
		}
		keys := map[string]string{}
		for _, check := range cfg.Checks {
			if check.Kind == "external_tls" {
				keys[check.ID] = check.VerifierKey
			}
		}
		if len(keys) == 0 {
			return invalid("", "expected external_tls checks")
		}
		for _, id := range p.Required {
			if keys[id] == "" {
				return invalid(id, "expected a unique external_tls check")
			}
			delete(keys, id)
		}
		groups := map[string]bool{}
		for _, g := range p.Groups {
			if !managedID.MatchString(g.ID) || groups[g.ID] {
				return invalid(g.ID, "invalid or duplicate group")
			}
			groups[g.ID] = true
			distinct := map[string]bool{}
			for _, id := range g.Checks {
				if keys[id] == "" {
					return invalid(id, "unknown or repeated external_tls check")
				}
				distinct[keys[id]] = true
				delete(keys, id)
			}
			if g.Minimum < 1 || g.Minimum > len(distinct) {
				return invalid(g.ID, "minimum exceeds distinct verifier keys or is not positive")
			}
		}
		if len(keys) > 0 {
			return invalid("", "assign every external_tls check to required or one group")
		}
	}
	return nil
}
