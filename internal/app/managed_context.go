package app

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"filippo.io/mkcert/internal/fileio"
)

type managedContext struct {
	Version int    `json:"schema_version"`
	State   string `json:"state"`
	CA      string `json:"ca_id"`
	Project string `json:"project_id,omitempty"`
}

func contextPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("user configuration directory must be absolute")
	}
	return filepath.Join(dir, "mkcert-0disoft", "context.json"), nil
}

func loadContext(path string) (*managedContext, error) {
	var saved managedContext
	if err := readCAState(path, &saved); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if saved.Version != 1 || !filepath.IsAbs(saved.State) || !managedID.MatchString(saved.CA) || saved.Project != "" && !managedID.MatchString(saved.Project) {
		return nil, fmt.Errorf("invalid managed context in %q", path)
	}
	return &saved, nil
}

func (c managedCommand) contextCommand(out io.Writer) error {
	path, err := contextPath()
	if err != nil {
		return err
	}
	if c.verb == "show" {
		saved, err := loadContext(path)
		if err != nil {
			return err
		}
		return writeIssuanceJSON(out, saved)
	}
	unlock, err := lockCAState(filepath.Join(filepath.Dir(path), "context.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if c.verb == "clear" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return writeIssuanceJSON(out, nil)
	}
	state := c.root
	if state == "~" || strings.HasPrefix(filepath.ToSlash(state), "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		state = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(filepath.ToSlash(state), "~"), "/"))
	}
	state, err = fileio.ResolvedPath(state)
	if err != nil {
		return err
	}
	saved := managedContext{1, state, c.authority, c.project}
	if err := writeCAState(path, saved); err != nil {
		return err
	}
	return writeIssuanceJSON(out, saved)
}

func (c *managedCommand) applyContext(flags *flag.FlagSet) error {
	spec, _ := lookupManaged(c.action)
	if c.noContext || !slices.Contains(spec.options(), "no-context") {
		return nil
	}
	explicit := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if explicit["state"] && explicit["ca"] {
		return nil
	}
	path, err := contextPath()
	if err != nil {
		// No user directory: require explicit CLI selectors.
		return nil
	}
	saved, err := loadContext(path)
	if err != nil {
		return fmt.Errorf("managed context (use --no-context to bypass): %w", err)
	}
	if saved == nil {
		return nil
	}
	if !explicit["state"] {
		c.root = saved.State
	}
	if !explicit["ca"] {
		c.authority = saved.CA
	}
	c.usedContext = true
	if c.action == "service" && c.verb != "install" || c.action == "diff" && c.planID != "" || c.outstanding {
		return nil
	}
	if explicit["project"] || c.allProjects || c.action == "plan" && c.operation == "retire" || c.action == "status" && c.planID != "" {
		return nil
	}
	// Never infer the project to unregister or carry it to a different authority.
	if c.action == "unregister" || !slices.Contains(spec.options(), "project") || c.authority != saved.CA {
		return nil
	}
	state, err := fileio.ResolvedPath(c.root)
	if err != nil {
		return err
	}
	if fileio.SamePath(state, saved.State) {
		c.project = saved.Project
	}
	return nil
}
