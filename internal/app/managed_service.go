package app

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
)

type serviceRunner func(context.Context, string, ...string) (string, error)

func runServiceCommand(ctx context.Context, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = time.Second
	output, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(output))
	if err != nil {
		return text, fmt.Errorf("%s %s: %w: %s", bin, args[0], err, text)
	}
	return text, nil
}

func (c managedCommand) service(ctx context.Context, out io.Writer) error {
	root, err := fileio.ResolvedPath(c.root)
	if err != nil {
		return err
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	if !filepath.IsAbs(config) || !filepath.IsAbs(u.HomeDir) {
		return fmt.Errorf("service requires absolute user directories")
	}
	identity := root
	if runtime.GOOS == "windows" {
		identity = strings.ToLower(root)
	}
	name := "io.mkcert.watch." + certificate.Fingerprint([]byte(u.Uid + "\x00" + identity + "\x00" + c.authority))[:24]
	path, err := servicePath(runtime.GOOS, config, u.HomeDir, name)
	if err != nil {
		return err
	}
	spec := serviceSpec{Name: name, Path: path, Platform: runtime.GOOS, uid: u.Uid}
	if c.verb == "install" {
		store, err := openManagedStore(root, c.authority, false)
		if err != nil {
			return err
		}
		a, err := store.loadIndex()
		if err != nil {
			return err
		}
		if a.Version != 3 || (!c.allProjects && a.ProjectRefs[c.project] == "") {
			return fmt.Errorf("service requires v3 state and a registered project or --all")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		spec.Arguments = c.serviceArgs(exe, root)
		spec.Apply = c.apply
	}
	marker := filepath.Join(config, "mkcert-0disoft", "services", name+".json")
	if err := spec.manage(ctx, c.verb, c.dryRun, marker, runServiceCommand); err != nil {
		return err
	}
	return writeIssuanceJSON(out, spec)
}

type serviceReceipt struct {
	Unregistered bool     `json:"unregistered,omitempty"`
	Digest       string   `json:"sha256"`
	Arguments    []string `json:"arguments"`
	Apply        bool     `json:"apply"`
}

func (s *serviceSpec) manage(ctx context.Context, verb string, preview bool, marker string, run serviceRunner) error {
	if preview {
		data, err := s.render()
		if err != nil {
			return err
		}
		s.Definition = string(data)
		s.Status = "preview"
		return nil
	}
	unlock, err := lockCAStateContext(ctx, marker+".lock")
	if err != nil {
		return err
	}
	defer unlock()
	var receipt serviceReceipt
	err = readCAState(marker, &receipt)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if verb == "install" {
		if err == nil {
			return fmt.Errorf("user service already installed; uninstall before changing settings")
		}
		data, err := s.render()
		if err != nil {
			return err
		}
		// schtasks reads XML as UTF-16. Preserve non-ASCII user and state paths.
		if s.Platform == "windows" {
			units := utf16.Encode([]rune(string(data)))
			data = []byte{0xff, 0xfe}
			for _, u := range units {
				data = binary.LittleEndian.AppendUint16(data, u)
			}
		}
		if err := os.MkdirAll(filepath.Dir(s.Path), 0700); err != nil {
			return err
		}
		if err := writeNewManagedFile(fileio.Output{Path: s.Path, Data: data, Mode: 0600}); err != nil {
			return err
		}
		receipt = serviceReceipt{Digest: certificate.Fingerprint(data), Arguments: s.Arguments, Apply: s.Apply}
		if err := writeCAState(marker, receipt); err != nil {
			return errors.Join(err, os.Remove(s.Path))
		}
		if err := s.control(ctx, verb, run); err != nil {
			// If registration succeeded but starting failed, keep the receipt so
			// the user can remove the registered task safely.
			if s.Status == "registered" {
				return fmt.Errorf("%w; service registered, use service uninstall to remove it", err)
			}
			return errors.Join(err, os.Remove(s.Path), os.Remove(marker))
		}
		s.Status = "installed"
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		s.Status = "absent"
		return nil
	}
	s.Arguments, s.Apply = receipt.Arguments, receipt.Apply
	verify := func() error {
		data, err := readBoundedRegularFile(s.Path, maxCAStateSize)
		if err != nil {
			return err
		}
		if certificate.Fingerprint(data) != receipt.Digest {
			return fmt.Errorf("service configuration changed outside mkcert: %s", s.Path)
		}
		return nil
	}
	if receipt.Unregistered {
		if verb != "uninstall" {
			return fmt.Errorf("service cleanup pending; run service uninstall")
		}
	} else {
		if err := verify(); err != nil {
			return err
		}
		if err := s.control(ctx, verb, run); err != nil {
			return err
		}
		if verb == "uninstall" {
			receipt.Unregistered = true
			if err := writeCAState(marker, receipt); err != nil {
				return fmt.Errorf("service unregistered but could not checkpoint cleanup: %w", err)
			}
		}
	}
	if verb == "uninstall" {
		if err := verify(); err == nil {
			if err := os.Remove(s.Path); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(marker); err != nil {
			return err
		}
		s.Status = "removed"
	}
	return nil
}

func (s *serviceSpec) control(ctx context.Context, verb string, run serviceRunner) error {
	query := func(bin string, args ...string) error {
		text, err := run(ctx, bin, args...)
		if s.Platform == "darwin" {
			// launchctl print includes inherited environment variables.
			var states []string
			for _, line := range strings.Split(text, "\n") {
				if field := strings.TrimSpace(line); strings.HasPrefix(field, "state = ") {
					states = append(states, field)
					break
				}
			}
			text = strings.Join(states, "")
		}
		s.Status, s.Detail = "registered", text
		return err
	}
	switch s.Platform {
	case "linux":
		unit := filepath.Base(s.Path)
		switch verb {
		case "install":
			if _, err := run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
				return err
			}
			if _, err := run(ctx, "systemctl", "--user", "enable", unit); err != nil {
				return err
			}
			s.Status = "registered"
			_, err := run(ctx, "systemctl", "--user", "start", unit)
			return err
		case "status":
			return query("systemctl", "--user", "show", "--property=ActiveState,SubState,UnitFileState", unit)
		case "uninstall":
			_, err := run(ctx, "systemctl", "--user", "disable", "--now", unit)
			return err
		}
	case "darwin":
		domain := "gui/" + s.uid
		switch verb {
		case "install":
			_, err := run(ctx, "launchctl", "bootstrap", domain, s.Path)
			return err
		case "status":
			return query("launchctl", "print", domain+"/"+s.Name)
		case "uninstall":
			_, err := run(ctx, "launchctl", "bootout", domain+"/"+s.Name)
			return err
		}
	case "windows":
		switch verb {
		case "install":
			if _, err := run(ctx, "schtasks.exe", "/Create", "/TN", s.Name, "/XML", s.Path); err != nil {
				return err
			}
			s.Status = "registered"
			_, err := run(ctx, "schtasks.exe", "/Run", "/TN", s.Name)
			return err
		case "status":
			return query("schtasks.exe", "/Query", "/TN", s.Name, "/FO", "LIST")
		case "uninstall":
			if _, err := run(ctx, "schtasks.exe", "/End", "/TN", s.Name); err != nil {
				return err
			}
			_, err := run(ctx, "schtasks.exe", "/Delete", "/TN", s.Name, "/F")
			return err
		}
	}
	return fmt.Errorf("unsupported service operation")
}
