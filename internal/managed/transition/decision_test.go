package transition

import "testing"

func TestRecoveryDecisions(t *testing.T) {
	for _, test := range []struct {
		phase, action          string
		reserved, last, active bool
		want                   Step
	}{
		{"planned", "apply", false, false, false, Apply},
		{"staged", "resume", true, false, false, Apply},
		{Awaiting, "resume", true, false, false, Apply},
		{"verified", "resume", true, false, false, Commit},
		{"verified", "resume", false, true, false, Finalize},
		{"verified", "rollback", false, false, true, Finalize},
		{"complete", "apply", false, true, true, Done},
		{"complete", "rollback", false, false, true, Rollback},
		{"reverting", "resume", true, false, false, Rollback},
		{"reverted", "resume", false, true, false, Finalize},
		{"rolled_back", "rollback", false, true, false, Done},
	} {
		s := State{Kind: "deploy", Phase: test.phase, Action: test.action, Reserved: test.reserved, Last: test.last, Active: test.active, Current: true, V3: true}
		if got, err := s.Next(); err != nil || got != test.want {
			t.Fatalf("%+v: %v %v", s, got, err)
		}
	}
	for _, s := range []State{
		{Kind: "deploy", Phase: "removing", Action: "apply"},
		{Kind: "retire", Phase: "staged", Action: "resume"},
		{Kind: "deploy", Phase: "planned", Action: "resume", Current: true},
		{Kind: "deploy", Phase: "planned", Action: "apply", Current: true, Policy: true, Targeted: true, V3: true},
		{Kind: "retire", Phase: "complete", Action: "rollback", Last: true, RetirementChanged: true},
	} {
		if _, err := s.Next(); err == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
	if _, err := Terminal("staged"); err == nil {
		t.Fatal("premature commit")
	}
	if _, err := Reservation("other", "mine", true); err == nil {
		t.Fatal("lost reservation")
	}
	if _, err := Checkpoint("first", "verified", []string{"web"}, map[string]string{"web": "pending"}); err == nil {
		t.Fatal("inconsistent checkpoint")
	}
}
