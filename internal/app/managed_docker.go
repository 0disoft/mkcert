package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

type managedDocker struct {
	run composeCommand
	// Independent Compose groups can record references to the same artifact.
	mu         sync.Mutex
	engineSeen bool
	engine     string
}

type managedArtifactOrigin struct {
	Version   int    `json:"schema_version"`
	Engine    string `json:"docker_engine,omitempty"`
	Uncertain bool   `json:"uncertain,omitempty"`
}

func (s managedStore) originPath(artifact string) string {
	return filepath.Join(s.artifact(artifact), "docker-origin.json")
}

func (s managedStore) initializeArtifactOrigin(artifact string) error {
	return writeCAState(s.originPath(artifact), &managedArtifactOrigin{Version: 1})
}

func (s managedStore) artifactOrigin(artifact string) (managedArtifactOrigin, error) {
	var origin managedArtifactOrigin
	if err := readCAState(s.originPath(artifact), &origin); err != nil {
		return origin, err
	}
	if origin.Version != 1 || (origin.Engine != "" && !validDockerEngineID(origin.Engine)) {
		return origin, fmt.Errorf("invalid Docker origin for deployment %q", artifact)
	}
	return origin, nil
}

func validDockerEngineID(id string) bool {
	return id != "" && len(id) <= 128 && !strings.ContainsAny(id, " \t\r\n")
}

func (s managedStore) dockerEngine(ctx context.Context) (string, error) {
	if s.docker == nil {
		return "", fmt.Errorf("Docker inspection is unavailable")
	}
	data, err := s.docker.run(ctx, s.dir, "info", "--format", "{{.ID}}")
	if err != nil {
		return "", fmt.Errorf("identify Docker engine: %w", err)
	}
	id := strings.TrimSpace(string(data))
	if !validDockerEngineID(id) {
		return "", fmt.Errorf("Docker engine did not report its identity")
	}
	return id, nil
}

func deploymentArtifacts(d *managed.Deployment) []string {
	if d == nil {
		return nil
	}
	ids := []string{d.Artifact}
	for _, id := range d.CertificateArtifacts {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func (s managedStore) recordComposeUse(ctx context.Context, d managed.Deployment, timeout time.Duration) error {
	if s.docker == nil {
		return nil
	}
	s.docker.mu.Lock()
	defer s.docker.mu.Unlock()
	for _, id := range deploymentArtifacts(&d) {
		origin, err := s.artifactOrigin(id)
		if errors.Is(err, os.ErrNotExist) {
			// Older artifacts have no complete history. Keep them untracked.
			continue
		}
		if err != nil {
			return err
		}
		if origin.Uncertain {
			continue
		}
		if !s.docker.engineSeen {
			identifyCtx, cancel := context.WithTimeout(ctx, timeout)
			s.docker.engine, _ = s.dockerEngine(identifyCtx)
			cancel()
			s.docker.engineSeen = true
		}
		engine := s.docker.engine
		if engine != "" && origin.Engine == engine {
			continue
		}
		if engine == "" || origin.Engine != "" {
			origin.Uncertain = true
		} else {
			origin.Engine = engine
		}
		if err := writeCAState(s.originPath(id), &origin); err != nil {
			return err
		}
	}
	return nil
}

type managedDockerInventory struct {
	engine   string
	projects map[string]bool
	// Exact bind sources are true. Their unmounted ancestors are false.
	binds map[string]bool
}

type managedContainerMounts struct {
	ID      string
	Project string
	Mounts  []struct {
		Type, Source string
	}
}

const managedInspectFormat = `{"ID":{{json .Id}},"Project":{{json (index .Config.Labels "com.docker.compose.project")}},"Mounts":{{json .Mounts}}}`

func (s managedStore) dockerInventory(ctx context.Context, timeout time.Duration) (managedDockerInventory, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	engine, err := s.dockerEngine(ctx)
	if err != nil {
		return managedDockerInventory{}, err
	}
	inventory := managedDockerInventory{engine: engine, projects: make(map[string]bool)}
	out, err := s.docker.run(ctx, s.dir, "container", "ls", "--all", "--quiet", "--no-trunc")
	if err != nil {
		return inventory, fmt.Errorf("list Docker containers: %w", err)
	}
	ids := strings.Fields(string(out))
	for _, id := range ids {
		if !managedFingerprint(id) {
			return inventory, fmt.Errorf("Docker returned an invalid container ID")
		}
	}
	// Replicas can report the same bind source across multiple inspect batches.
	seenSources := make(map[string]struct{})
	for batch := range slices.Chunk(ids, 32) {
		args := append([]string{"container", "inspect", "--format", managedInspectFormat}, batch...)
		data, err := s.docker.run(ctx, s.dir, args...)
		if err != nil {
			return inventory, fmt.Errorf("inspect Docker containers: %w", err)
		}
		if err := inventory.readContainers(ctx, data, batch, seenSources); err != nil {
			return inventory, err
		}
	}
	if current, err := s.dockerEngine(ctx); err != nil || current != engine {
		return inventory, fmt.Errorf("Docker engine changed or became unavailable during inspection")
	}
	return inventory, nil
}

func (i *managedDockerInventory) readContainers(ctx context.Context, data []byte, ids []string, seenSources map[string]struct{}) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	seen := make(map[string]bool, len(ids))
	for {
		var row managedContainerMounts
		if err := decoder.Decode(&row); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fmt.Errorf("parse Docker mount inventory: %w", err)
		}
		if seen[row.ID] || !slices.Contains(ids, row.ID) {
			return fmt.Errorf("Docker returned an unexpected container during inspection")
		}
		seen[row.ID] = true
		if row.Project != "" {
			i.projects[row.Project] = true
		}
		for _, mount := range row.Mounts {
			if mount.Type != "bind" {
				continue
			}
			if _, seen := seenSources[mount.Source]; seen {
				continue
			}
			path, err := dockerBindPath(ctx, mount.Source)
			if err != nil {
				return err
			}
			resolved, err := fileio.ResolvedPath(path)
			if err != nil {
				return fmt.Errorf("resolve Docker bind source: %w", err)
			}
			i.addBind(filepath.Clean(path))
			i.addBind(resolved)
			seenSources[mount.Source] = struct{}{}
		}
	}
	if len(seen) != len(ids) {
		return fmt.Errorf("Docker mount inventory is incomplete")
	}
	return nil
}

func dockerBindPath(ctx context.Context, path string) (string, error) {
	if runtime.GOOS == "windows" {
		// Docker Desktop can report drive binds in either its own or WSL's namespace.
		for _, prefix := range []string{"/run/desktop/mnt/host/", "/mnt/"} {
			mounted, ok := strings.CutPrefix(path, prefix)
			if !ok {
				continue
			}
			drive, rest, _ := strings.Cut(mounted, "/")
			if len(drive) == 1 && strings.Contains("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", drive) {
				path = filepath.FromSlash(drive + ":/" + rest)
			}
			break
		}
	}
	if runtime.GOOS == "linux" && (strings.HasPrefix(path, `\\`) || (len(path) >= 3 && path[1] == ':' && (path[2] == '\\' || path[2] == '/'))) {
		// Docker Desktop can report Windows bind sources when queried from WSL.
		translated, err := exec.CommandContext(ctx, "wslpath", "-u", "-a", path).Output()
		if err != nil {
			return "", fmt.Errorf("translate Windows Docker bind source: %w", err)
		}
		path = strings.TrimRight(string(translated), "\r\n")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("Docker returned a bind source outside the local filesystem namespace")
	}
	return path, nil
}

func (i *managedDockerInventory) addBind(path string) {
	// A Docker bind may use a case-insensitive filesystem even from Linux.
	if i.binds == nil {
		i.binds = make(map[string]bool)
	}
	key := projectPathKey(path)
	_, indexed := i.binds[key]
	i.binds[key] = true
	if indexed {
		return
	}
	for {
		parent := filepath.Dir(path)
		if parent == path {
			return
		}
		key := projectPathKey(parent)
		if _, indexed := i.binds[key]; indexed {
			return
		}
		i.binds[key] = false
		path = parent
	}
}

func (i managedDockerInventory) bindsArtifact(path string) bool {
	if len(i.binds) == 0 {
		return false
	}
	// A bind on or below the artifact protects it.
	if _, indexed := i.binds[projectPathKey(path)]; indexed {
		return true
	}
	// Only an actual bind above the artifact protects it, not a sibling bind.
	for {
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		if i.binds[projectPathKey(parent)] {
			return true
		}
		path = parent
	}
}
