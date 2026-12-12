package app

import (
	"bytes"
	"flag"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestManagedCatalog(t *testing.T) {
	isolateManagedContext(t)
	sets := completionSets()
	seen := map[string]bool{}
	for _, spec := range managedCommands {
		t.Run(spec.name, func(t *testing.T) {
			if seen[spec.name] {
				t.Fatal("duplicate command")
			}
			seen[spec.name] = true
			flags := (&managedCommand{action: spec.name}).flags(io.Discard)
			for _, option := range spec.options() {
				if flags.Lookup(option) == nil {
					t.Fatal("undefined flag", option)
				}
			}
			var stdout, stderr bytes.Buffer
			if code := Run([]string{"managed", spec.name, "--help"}, nil, &stdout, &stderr, ""); code != 0 || stderr.Len() != 0 || !strings.HasPrefix(stdout.String(), "Usage: "+spec.synopsis()+"\n") {
				t.Fatalf("help: %d %q %q", code, stdout.String(), stderr.String())
			}
			index := slices.IndexFunc(sets, func(set completionSet) bool { return set.key == spec.name })
			if index < 0 {
				t.Fatal("missing completion")
			}
			flags.VisitAll(func(f *flag.Flag) {
				allowed := slices.Contains(spec.options(), f.Name)
				if allowed != slices.Contains(sets[index].words, "--"+f.Name) || allowed != strings.Contains(stdout.String(), "\n  --"+f.Name+" ") {
					t.Errorf("inconsistent --%s", f.Name)
				}
			})
			for _, missing := range strings.Fields(spec.required) {
				args := []string{spec.name}
				for _, name := range strings.Fields(spec.required) {
					if name != missing {
						args = append(args, "--"+name, "abc")
					}
				}
				if _, err := parseManagedCommand(args, io.Discard); err == nil || !strings.Contains(err.Error(), "--"+missing+" is required") {
					t.Errorf("missing --%s: %v", missing, err)
				}
			}
		})
	}
}

func TestShellCompletionCLI(t *testing.T) {
	for _, shell := range []string{"bash", "fish", "zsh", "powershell"} {
		var out, stderr bytes.Buffer
		if code := Run([]string{"completion", shell}, nil, &out, &stderr, ""); code != 0 || stderr.Len() != 0 {
			t.Fatalf("%s: %d %s", shell, code, stderr.String())
		}
		for _, word := range []string{"--independent", "--deployment", "--resume-ready", "--rotation", "-verify-project", "mkcert-0disoft"} {
			if !strings.Contains(out.String(), word) {
				t.Fatalf("%s missing %s", shell, word)
			}
		}
	}
	for _, args := range [][]string{{"completion", "invalid"}, {"managed", "invalid", "--help"}, {"managed", "renew", "--state", "x", "--ca", "dev", "--all", "--check", "--apply"}} {
		var out, stderr bytes.Buffer
		if code := Run(args, nil, &out, &stderr, ""); code == 0 || out.Len() != 0 || stderr.Len() == 0 {
			t.Fatal(args, code, out.String(), stderr.String())
		}
	}
	c, err := parseCommand([]string{"--", "completion"}, io.Discard)
	if err != nil || c.action != commandIssue || !slices.Equal(c.args, []string{"completion"}) {
		t.Fatalf("escaped hostname: %+v %v", c, err)
	}
}
