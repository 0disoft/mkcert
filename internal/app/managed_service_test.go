package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"howett.net/plist"
)

func TestUserServiceLifecycle(t *testing.T) {
	for _, platform := range []string{"windows", "linux", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "receipt.json")
			path, err := servicePath(platform, dir, dir, "io.mkcert.watch.test")
			if err != nil {
				t.Fatal(err)
			}
			c, err := parseManagedCommand([]string{"service", "install", "--state", dir, "--ca", "dev", "--all", "--apply", "--live"}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			spec := serviceSpec{Platform: platform, Name: "io.mkcert.watch.test", Path: path, uid: "S-1-5-21-1000", Apply: true, Arguments: c.serviceArgs("mkcert app", filepath.Join(dir, "A & B"))}
			args, err := parseManagedCommand(spec.Arguments[2:], io.Discard)
			if err != nil || !args.persist || !args.noContext || !args.apply || !args.live || !args.allProjects {
				t.Fatal(args, err)
			}
			var calls []string
			run := func(ctx context.Context, bin string, args ...string) (string, error) {
				calls = append(calls, bin+" "+strings.Join(args, " "))
				if bin == "launchctl" && args[0] == "print" {
					return "state = active\nenvironment = { PRIVATE = value }", nil
				}
				return "active", nil
			}
			do := func(verb string, preview bool) {
				t.Helper()
				if err := spec.manage(t.Context(), verb, preview, marker, run); err != nil {
					t.Fatal(err)
				}
			}
			do("install", true)
			if _, err := os.Stat(path); !os.IsNotExist(err) || len(calls) != 0 {
				t.Fatal("preview modified service")
			}
			do("install", false)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch platform {
			case "windows":
				if !bytes.HasPrefix(data, []byte{0xff, 0xfe}) || len(data)%2 != 0 {
					t.Fatal("expected UTF-16LE task file")
				}
				var units []uint16
				for i := 2; i < len(data); i += 2 {
					units = append(units, binary.LittleEndian.Uint16(data[i:]))
				}
				decoded := string(utf16.Decode(units))
				if strings.HasPrefix(decoded, "<?xml") {
					t.Fatal("encoding declaration conflicts with scheduler XML text")
				}
				var task struct {
					RunLevel string `xml:"Principals>Principal>RunLevel"`
					Args     string `xml:"Actions>Exec>Arguments"`
				}
				if err := xml.Unmarshal([]byte(decoded), &task); err != nil || task.RunLevel != "LeastPrivilege" || !strings.Contains(task.Args, "A & B") {
					t.Fatal(task, err)
				}
			case "darwin":
				var agent struct{ ProgramArguments []string }
				if _, err := plist.Unmarshal(data, &agent); err != nil || !slices.Equal(agent.ProgramArguments, spec.Arguments) {
					t.Fatal(agent, err)
				}
			case "linux":
				if !bytes.Contains(data, []byte(`ExecStart=:"mkcert app"`)) || !bytes.Contains(data, []byte("WantedBy=default.target")) {
					t.Fatal(string(data))
				}
			}
			if err := spec.manage(t.Context(), "install", false, marker, run); err == nil {
				t.Fatal("duplicate install")
			}
			do("status", false)
			if spec.Detail != "active" && !(platform == "darwin" && spec.Detail == "state = active") {
				t.Fatal(spec)
			}
			if err := os.WriteFile(path, []byte("edited"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := spec.manage(t.Context(), "uninstall", false, marker, run); err == nil {
				t.Fatal("removed modified file")
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			do("uninstall", false)
			if len(calls) < 3 {
				t.Fatal(calls)
			}
			for _, file := range []string{marker, path} {
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Fatal(file, err)
				}
			}
			do("status", false)
			if spec.Status != "absent" {
				t.Fatal(spec)
			}
		})
	}
}

func TestServicePreview(t *testing.T) {
	root, _ := auditFixture(t)
	args := []string{"service", "install", "--all", "--dry-run", "--state", root, "--ca", "dev"}
	out := onboardingCLI(t, true, args...)
	if !strings.Contains(out, `"apply": false`) || !strings.Contains(out, "--persist") || strings.Contains(out, "--apply") {
		t.Fatal(out)
	}
	onboardingCLI(t, false, append(args, "--require-external-tls")...)
	onboardingCLI(t, false, append(args, "--project", "app")...)
	onboardingCLI(t, false, "service", "status", "--apply", "--state", root, "--ca", "dev")
}

func TestServiceUninstallResumesLocalCleanup(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "receipt.json")
	s := serviceSpec{Platform: "linux", Name: "test", Path: filepath.Join(dir, "test.service"), Arguments: []string{"mkcert", "managed", "watch"}}
	run := func(context.Context, string, ...string) (string, error) { return "", nil }
	if err := s.manage(t.Context(), "install", false, marker, run); err != nil {
		t.Fatal(err)
	}
	calls := 0
	unregister := func(context.Context, string, ...string) (string, error) {
		calls++
		return "", os.WriteFile(s.Path, []byte("changed during removal"), 0600)
	}
	if err := s.manage(t.Context(), "uninstall", false, marker, unregister); err == nil || !strings.Contains(err.Error(), "configuration changed") {
		t.Fatalf("expected interrupted cleanup: %v", err)
	}
	var receipt serviceReceipt
	if err := readCAState(marker, &receipt); err != nil || !receipt.Unregistered {
		t.Fatal(receipt, err)
	}
	if err := os.Remove(s.Path); err != nil {
		t.Fatal(err)
	}
	if err := s.manage(t.Context(), "uninstall", false, marker, unregister); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) || calls != 1 || s.Status != "removed" {
		t.Fatal(err, calls, s.Status)
	}
	if err := s.manage(t.Context(), "install", false, marker, run); err != nil {
		t.Fatal(err)
	}
}
