package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var composeServiceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

type composeCommand func(ctx context.Context, dir string, args ...string) ([]byte, error)

func runDockerCompose(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return runDocker(ctx, dir, append([]string{"compose"}, args...)...)
}

func runDocker(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if exit, ok := err.(*exec.ExitError); ok && len(exit.Stderr) != 0 {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
	}
	return out, err
}

type composeBind struct {
	Type   string `json:"type"`
	Source string `json:"source"`
}

type composeConfiguration struct {
	Name     string                          `json:"name"`
	Services map[string]composeServiceConfig `json:"services"`
}

type composeServiceConfig struct {
	Volumes     []composeBind   `json:"volumes"`
	DependsOn   json.RawMessage `json:"depends_on"`
	NetworkMode string          `json:"network_mode"`
	IPC         string          `json:"ipc"`
	PID         string          `json:"pid"`
	VolumesFrom []string        `json:"volumes_from"`
	Links       []string        `json:"links"`
}

type projectCompose struct {
	file, overrideFile, name, revision string
	run                                composeCommand
}

func (c projectCompose) command(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	dir := filepath.Dir(c.file)
	flags := []string{"--project-directory", dir, "-f", c.file}
	if c.overrideFile != "" {
		flags = append(flags, "-f", c.overrideFile)
	}
	if c.name != "" {
		flags = append(flags, "--project-name", c.name)
	}
	return c.run(ctx, dir, append(flags, args...)...)
}

func resolveProjectCompose(ctx context.Context, file string, run composeCommand) (projectCompose, composeConfiguration, error) {
	compose := projectCompose{file: file, run: run}
	var config composeConfiguration
	data, err := compose.command(ctx, "config", "--format", "json")
	if err != nil {
		return compose, config, fmt.Errorf("read resolved Docker Compose configuration: %w", err)
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return compose, config, fmt.Errorf("parse Docker Compose configuration: %w", err)
	}
	if !composeServiceName.MatchString(config.Name) {
		return compose, config, fmt.Errorf("Docker Compose did not report a valid project name")
	}
	compose.name, compose.revision = config.Name, fingerprint(data)
	return compose, config, nil
}

func prepareProjectCompose(ctx context.Context, plan projectPlan, run composeCommand) (projectCompose, error) {
	compose, config, err := resolveProjectCompose(ctx, plan.composeFile, run)
	if err != nil {
		return compose, err
	}
	return compose, validateComposeBindings(plan, config)
}

func validateComposeBindings(plan projectPlan, config composeConfiguration) error {
	for _, pair := range plan.pairs {
		service, exists := config.Services[pair.composeService]
		if !exists {
			return fmt.Errorf("entry %q references unknown Compose service %q", pair.id, pair.composeService)
		}
		if !composeMountsPair(service.Volumes, pair.output) {
			return fmt.Errorf("Compose service %q must bind-mount a directory containing both PEM files for entry %q", pair.composeService, pair.id)
		}
	}
	return nil
}

func composeMountsPair(volumes []composeBind, pair certificateOutput) bool {
	for _, volume := range volumes {
		if volume.Type != "bind" || !filepath.IsAbs(volume.Source) {
			continue
		}
		dir, err := resolvedPath(volume.Source)
		if err != nil {
			continue
		}
		info, err := os.Stat(dir)
		if err == nil && info.IsDir() && pathInside(dir, pair.file) && pathInside(dir, pair.keyFile) {
			return true
		}
	}
	return false
}

func pathInside(dir, path string) bool {
	relative, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(relative)
}

func (c projectCompose) restart(ctx context.Context, services []string) error {
	if _, err := c.command(ctx, append([]string{"restart", "--no-deps"}, services...)...); err != nil {
		return fmt.Errorf("restart Compose services %s: %w", strings.Join(services, ", "), err)
	}
	return nil
}

type composeContainerStatus struct {
	Service string
	State   string
	Health  string
}

func (c projectCompose) containerStatuses(ctx context.Context, services []string) ([]composeContainerStatus, error) {
	data, err := c.command(ctx, append([]string{"ps", "--all", "--format", "json"}, services...)...)
	if err != nil {
		return nil, fmt.Errorf("read running Compose services: %w", err)
	}
	var statuses []composeContainerStatus
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		var row json.RawMessage
		if err := decoder.Decode(&row); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("parse Compose service state: %w", err)
		}
		var containers []composeContainerStatus
		if row[0] == '[' {
			err = json.Unmarshal(row, &containers)
		} else {
			containers = make([]composeContainerStatus, 1)
			err = json.Unmarshal(row, &containers[0])
		}
		if err != nil {
			return nil, fmt.Errorf("parse Compose service state: %w", err)
		}
		statuses = append(statuses, containers...)
	}
	return statuses, nil
}

func (c projectCompose) requireRunning(ctx context.Context, services []string) error {
	containers, err := c.containerStatuses(ctx, services)
	if err != nil {
		return err
	}
	running := make(map[string]bool, len(services))
	for _, container := range containers {
		if container.State != "running" {
			return fmt.Errorf("Compose service %q has a container that is %s; start it before deployment", container.Service, container.State)
		}
		running[container.Service] = true
	}
	for _, service := range services {
		if !running[service] {
			return fmt.Errorf("Compose service %q has no running containers", service)
		}
	}
	return nil
}
