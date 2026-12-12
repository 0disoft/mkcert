// Package transition decides the next durable deployment step without performing I/O.
package transition

import "fmt"

const Awaiting = "awaiting_external"

type Step int

const (
	Done Step = iota
	Apply
	Rollout
	Commit
	Rollback
	Finalize
)

type State struct {
	Phase, Kind, Action                                string
	Reserved, Last, Active, Current, RetirementChanged bool
	V3, Progressive, Policy, Targeted                  bool
}

func ValidPhase(kind, phase string) bool {
	switch phase {
	case "planned", "verified", "complete", "reverting", "reverted", "rolled_back":
		return kind == "retire" || kind == "deploy"
	case "staged", Awaiting:
		return kind == "deploy"
	case "removing":
		return kind == "retire"
	}
	return false
}

func (s State) Next() (Step, error) {
	if !ValidPhase(s.Kind, s.Phase) || (s.Action != "apply" && s.Action != "resume" && s.Action != "rollback") || s.Reserved && (s.Last || s.Active) {
		return Done, fmt.Errorf("invalid managed plan transition %s %s %s", s.Kind, s.Phase, s.Action)
	}
	undo := s.Action == "rollback"
	if s.Targeted {
		if s.Policy {
			return Done, fmt.Errorf("use the whole plan for a policy-controlled rollout")
		}
		canChange := s.Phase == "planned" || s.Phase == "staged" || undo && s.Phase == Awaiting
		if !s.V3 || s.Kind != "deploy" || !canChange {
			return Done, fmt.Errorf("--deployment requires a current v3 deployment plan before confirmation")
		}
		start := s.Action == "apply" || s.Action == "resume" && s.Reserved
		if !s.Progressive && (!start || s.Phase != "planned") {
			return Done, fmt.Errorf("start a progressive rollout with apply --deployment")
		}
		return Rollout, nil
	}
	if s.Progressive && s.Phase == "staged" && !undo {
		return Rollout, nil
	}
	// Authority publication can succeed just before the terminal plan write.
	if s.Phase == "verified" && (s.Last || s.Active) || s.Phase == "reverted" && s.Last {
		return Finalize, nil
	}
	if s.Last {
		if s.Phase == "rolled_back" || s.Phase == "complete" && !undo {
			return Done, nil
		}
		if s.Kind == "retire" {
			if s.RetirementChanged {
				return Done, fmt.Errorf("authority changed after this plan completed")
			}
			if undo || s.Phase == "reverting" {
				return Rollback, nil
			}
		}
	}
	reverting := s.Phase == "reverting" || s.Phase == "reverted"
	if s.Reserved && reverting {
		return Rollback, nil
	}
	if s.Active && (s.Phase == "complete" || s.Phase == "reverting") {
		if undo || reverting {
			return Rollback, nil
		}
		return Done, nil
	}
	if !s.Current {
		return Done, fmt.Errorf("plan is stale; create a new plan")
	}
	if undo || reverting {
		if !s.Reserved {
			return Done, fmt.Errorf("only an applied plan can be rolled back")
		}
		return Rollback, nil
	}
	if s.Action == "resume" && !s.Reserved {
		return Done, fmt.Errorf("the plan has not been applied")
	}
	if s.Policy && s.Phase == "planned" {
		return Rollout, nil
	}
	if s.Phase == "verified" {
		return Commit, nil
	}
	if s.Phase == Awaiting && !s.Reserved {
		return Done, fmt.Errorf("external verification requires the reserved deployment plan")
	}
	if s.Phase == "complete" || s.Phase == "rolled_back" {
		return Done, fmt.Errorf("plan is no longer active")
	}
	return Apply, nil
}

// DestinationRollback decides whether a manual rollback still needs compensation.
func DestinationRollback(id, phase string, reserved bool) (bool, error) {
	if !reserved || phase == "" || phase == "pending" {
		return false, fmt.Errorf("deployment %q is not staged", id)
	}
	return phase != "restored", nil
}

func Terminal(phase string) (string, error) {
	switch phase {
	case "verified":
		return "complete", nil
	case "reverted":
		return "rolled_back", nil
	}
	return "", fmt.Errorf("cannot finalize plan in phase %q", phase)
}

func Reservation(pending, id string, commit bool) (bool, error) {
	if commit && pending != id {
		return false, fmt.Errorf("project reservation changed")
	}
	if pending != "" && pending != id {
		return false, fmt.Errorf("project reserved by plan %s", pending)
	}
	return commit || pending == "", nil
}

func Checkpoint(stage, status string, targets []string, rollout map[string]string) (bool, error) {
	if status != "verified" {
		return false, nil
	}
	for _, id := range targets {
		if rollout[id] != "verified" {
			return false, fmt.Errorf("stage %q checkpoint differs from deployment", stage)
		}
	}
	return true, nil
}
