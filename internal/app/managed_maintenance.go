package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

func (s managedStore) unregister(ctx context.Context, state *managed.Authority, c managedCommand, report *managedReport) (result error) {
	report.Project = c.project
	registry := maps.Clone(state.ProjectRegistry())
	project, ok := registry[c.project]
	if !ok {
		return fmt.Errorf("managed project %q is not registered", c.project)
	}
	if project.Pending != "" {
		return fmt.Errorf("resolve pending plan %s before unregistering", project.Pending)
	}
	if state.Pending != "" {
		return fmt.Errorf("resolve pending plan %s with managed resume or rollback", state.Pending)
	}
	if state.Next != "" || state.Previous != "" {
		return fmt.Errorf("finish or roll back the active managed operation before unregistering project %q", c.project)
	}
	if err := s.checkUnregisterConsumers(ctx, project, c.confirmInactive, c.timeout); err != nil {
		return err
	}
	backups := make(map[string]managedFileManifest)
	defer func() {
		if result == nil {
			return
		}
		for dir, before := range backups {
			err := s.updateFileManifest(dir, c.project, false, func(m *managedFileManifest) error {
				if m.Phase != "inactive" || m.Plan != "" || m.Active != nil || m.Staged != nil {
					return fmt.Errorf("file deployment manifest changed after deactivation")
				}
				*m = before
				return nil
			})
			if err != nil {
				result = errors.Join(result, fmt.Errorf("restore file manifest for project %q: %w", c.project, err))
			}
		}
	}()
	active := project.Deployment
	if active != nil {
		for _, out := range active.FileOutputs() {
			var before managedFileManifest
			err := s.updateFileManifest(out.Directory, c.project, false, func(m *managedFileManifest) error {
				before = *m
				m.Phase, m.Plan, m.Active, m.Staged = "inactive", "", nil, nil
				return nil
			})
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err == nil {
				backups[out.Directory] = before
			}
		}
	}
	delete(registry, c.project)
	next := *state
	next.SetProjectRegistry(registry)
	next.Revision++
	if state.Version == 3 {
		next.RegistryRevision++
	}
	if err := s.saveChanges(&next, c.project); err != nil {
		return err
	}
	*state = next
	return nil
}

func (s managedStore) checkUnregisterConsumers(ctx context.Context, project managed.ProjectState, confirm bool, timeout time.Duration) error {
	active := project.Deployment
	if active != nil && (active.ComposeFile == "" || len(active.Outputs) > 0) && !confirm {
		return fmt.Errorf("retire the file consumers for project %q, then use --confirm-inactive", project.Registration.ID)
	}
	plans, err := s.maintenancePlans()
	if err != nil {
		return err
	}
	artifacts := make(map[string]bool)
	keep := func(d *managed.Deployment) {
		if d != nil && d.ComposeFile != "" {
			for _, id := range deploymentArtifacts(d) {
				artifacts[id] = true
			}
		}
	}
	keep(active)
	for _, p := range plans {
		if p.Project == project.Registration.ID {
			keep(p.Previous)
			keep(p.Deployment)
			keep(p.Overlap)
		}
	}
	if len(artifacts) == 0 {
		return nil
	}
	inventory, err := s.dockerInventory(ctx, timeout)
	if err != nil {
		return err
	}
	if active != nil && inventory.projects[active.ComposeName] {
		return fmt.Errorf("Compose project %q still has containers, including stopped containers; remove them before unregistering", active.ComposeName)
	}
	ids := slices.Sorted(maps.Keys(artifacts))
	for _, id := range ids {
		if inventory.bindsArtifact(s.artifact(id)) {
			return fmt.Errorf("deployment artifact %q still has a Docker bind mount", id)
		}
	}
	if confirm {
		return nil
	}
	for _, id := range ids {
		origin, err := s.artifactOrigin(id)
		if errors.Is(err, os.ErrNotExist) {
			if _, err := os.Lstat(s.artifact(id)); errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		if err != nil || origin.Uncertain || origin.Engine != inventory.engine {
			return fmt.Errorf("Docker ownership of deployment %q cannot be established; confirm its consumers are retired with --confirm-inactive", id)
		}
	}
	return nil
}

type managedPruneReport struct {
	History     []historyRow      `json:"history,omitempty"`
	Reclaimable int64             `json:"reclaimable_bytes,omitempty"`
	Removed     int64             `json:"removed_bytes,omitempty"`
	Mode        string            `json:"mode"`
	DockerError string            `json:"docker_error,omitempty"`
	Artifacts   []managedPruneRow `json:"artifacts"`
}

type managedPruneRow struct {
	ID     string `json:"artifact"`
	Status string `json:"status"`
	Reason string `json:"reason_code"`
}

func (s managedStore) protectedArtifacts(state managed.Authority) (map[string]string, error) {
	plans, err := s.maintenancePlans()
	if err != nil {
		return nil, err
	}
	return protectedRecords(state, plans, make(map[string]bool))
}

func protectedRecords(state managed.Authority, plans []managedPlan, keepPlan map[string]bool) (map[string]string, error) {
	protected := make(map[string]string)
	type deploymentRef struct{ project, artifact string }
	var reachable []deploymentRef
	keep := func(project string, d *managed.Deployment, reason string) {
		if d != nil && project != "" {
			reachable = append(reachable, deploymentRef{project, d.Artifact})
		}
		for _, id := range deploymentArtifacts(d) {
			if protected[id] == "" {
				protected[id] = reason
			}
		}
	}
	for id, project := range state.ProjectRegistry() {
		keep(id, project.Deployment, "active_deployment")
	}
	keepPlan[state.Last] = true
	pendingFound := false
	pendingProjects := make(map[string]string)
	for id, slot := range state.Projects {
		keepPlan[slot.Last] = true
		if slot.Pending != "" {
			pendingProjects[slot.Pending] = id
		}
	}
	rollbacks := make(map[deploymentRef][]managedPlan)
	for _, p := range plans {
		if pendingProjects[p.ID] == p.Project {
			delete(pendingProjects, p.ID)
		}
		if p.ID == state.Pending {
			pendingFound = true
		}
		if p.Kind == "deploy" && (p.Phase == "verified" || p.Phase == "complete" || p.Phase == "reverting") &&
			p.Deployment != nil && state.LookupProject(p.Project).Registration.ID != "" {
			ref := deploymentRef{p.Project, p.Deployment.Artifact}
			rollbacks[ref] = append(rollbacks[ref], p)
		}
		if !p.protectsArtifacts(state) {
			continue
		}
		keepPlan[p.ID] = true
		keep(p.Project, p.Previous, "recoverable_plan")
		keep(p.Project, p.Deployment, "recoverable_plan")
		keep(p.Project, p.Overlap, "recoverable_plan")
		for _, member := range p.Members {
			if protected[member.Artifact] == "" {
				protected[member.Artifact] = "recoverable_plan"
			}
		}
	}
	if len(pendingProjects) != 0 {
		return nil, fmt.Errorf("pending project plan is unavailable")
	}
	if state.Pending != "" && !pendingFound {
		return nil, fmt.Errorf("pending managed plan %q is unavailable", state.Pending)
	}
	// Restoring an earlier deployment can make its own rollback available,
	// including after a CA rollback. Preserve the entire reachable chain.
	for i := 0; i < len(reachable); i++ {
		ref := reachable[i]
		for _, p := range rollbacks[ref] {
			keepPlan[p.ID] = true
			keep(p.Project, p.Previous, "recoverable_plan")
			keep(p.Project, p.Deployment, "recoverable_plan")
			keep(p.Project, p.Overlap, "recoverable_plan")
		}
		delete(rollbacks, ref)
	}
	return protected, nil
}

func (s managedStore) maintenancePlans() ([]managedPlan, error) {
	entries, err := managedMaintenanceDir(filepath.Join(s.dir, "plans"))
	if err != nil {
		return nil, err
	}
	var plans []managedPlan
	for _, entry := range entries {
		id, planFile := strings.CutSuffix(entry.Name(), ".json")
		if !planFile || !operationID.MatchString(id) {
			continue
		}
		p, err := s.loadPlan(id)
		if err != nil {
			return nil, fmt.Errorf("inspect managed plan %q: %w", id, err)
		}
		plans = append(plans, p)
	}
	return plans, nil
}

func (p managedPlan) protectsArtifacts(state managed.Authority) bool {
	if p.ID == state.Pending || p.ID == state.LookupProject(p.Project).Pending {
		return true
	}
	if p.Project != "" && state.LookupProject(p.Project).Registration.ID == "" {
		return false
	}
	return p.currentFor(state) && p.Current == state.Current && p.Phase != "rolled_back"
}

func managedMaintenanceDir(path string) ([]os.DirEntry, error) {
	resolved, err := fileio.ResolvedPath(path)
	if err != nil {
		return nil, err
	}
	if !fileio.SamePath(path, resolved) {
		return nil, fmt.Errorf("managed maintenance directory %q must not redirect", path)
	}
	entries, err := os.ReadDir(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}

func (s managedStore) prune(ctx context.Context, state managed.Authority, apply bool, timeout time.Duration, report *managedReport) error {
	result := &managedPruneReport{Mode: "preview", Artifacts: []managedPruneRow{}}
	report.Prune = result
	if apply {
		result.Mode = "apply"
	}
	protected, err := s.protectedArtifacts(state)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.dir, "deployments")
	entries, err := managedMaintenanceDir(dir)
	if err != nil || len(entries) == 0 {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var inventory managedDockerInventory
	var inspected bool
	var inspectErr error
	for _, entry := range entries {
		id := entry.Name()
		if !operationID.MatchString(id) {
			continue
		}
		row := managedPruneRow{ID: id, Status: "kept", Reason: protected[id]}
		if row.Reason == "" {
			if !entry.IsDir() {
				row.Reason = "unrecognized_artifact"
			} else {
				origin, err := s.artifactOrigin(id)
				switch {
				case err != nil || origin.Uncertain || origin.Engine == "":
					row.Reason = "unknown_docker_origin"
				default:
					if !inspected {
						inventory, inspectErr = s.dockerInventory(ctx, timeout)
						inspected = true
					}
					row.Reason = pruneMountReason(inventory, inspectErr, origin.Engine, s.artifact(id))
					if row.Reason == "" {
						artifact, _, err := openPrunableArtifact(root, dir, id)
						if err == nil {
							err = artifact.Close()
						}
						if err != nil {
							row.Reason = "unrecognized_artifact"
						} else {
							row.Status, row.Reason = "eligible", "unreferenced"
						}
					}
				}
			}
		}
		result.Artifacts = append(result.Artifacts, row)
	}
	if inspectErr != nil {
		result.DockerError = inspectErr.Error()
	}
	if !apply {
		return ctx.Err()
	}
	if inspectErr != nil {
		return inspectErr
	}
	if !slices.ContainsFunc(result.Artifacts, func(row managedPruneRow) bool { return row.Status == "eligible" }) {
		return ctx.Err()
	}
	// Refresh mounts under the authority lock immediately before removal.
	inventory, err = s.dockerInventory(ctx, timeout)
	if err != nil {
		result.DockerError = err.Error()
		for i := range result.Artifacts {
			row := &result.Artifacts[i]
			if row.Status == "eligible" {
				row.Status, row.Reason = "kept", "docker_unavailable"
			}
		}
		return err
	}
	for i := range result.Artifacts {
		row := &result.Artifacts[i]
		if row.Status != "eligible" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		origin, err := s.artifactOrigin(row.ID)
		if err != nil || origin.Uncertain || origin.Engine == "" {
			row.Status, row.Reason = "kept", "unknown_docker_origin"
			continue
		}
		if reason := pruneMountReason(inventory, nil, origin.Engine, s.artifact(row.ID)); reason != "" {
			row.Status, row.Reason = "kept", reason
			continue
		}
		if err := removeManagedArtifact(root, dir, row.ID); err != nil {
			row.Status, row.Reason = "failed", "removal_failed"
			return fmt.Errorf("remove deployment artifact %q: %w", row.ID, err)
		}
		row.Status = "removed"
	}
	return nil
}

func pruneMountReason(inventory managedDockerInventory, inspectErr error, engine, path string) string {
	switch {
	case inspectErr != nil:
		return "docker_unavailable"
	case inventory.engine != engine:
		return "different_docker_engine"
	case inventory.bindsArtifact(path):
		return "docker_bind_mount"
	default:
		return ""
	}
}

func openPrunableArtifact(root *os.Root, dir, id string) (*os.Root, []string, error) {
	path := filepath.Join(dir, id)
	resolved, err := fileio.ResolvedPath(path)
	if err != nil || !operationID.MatchString(id) || !fileio.SamePath(path, resolved) || !fileio.PathInside(dir, resolved) {
		return nil, nil, fmt.Errorf("artifact path %q must stay in the deployment directory without redirection", path)
	}
	artifact, err := root.OpenRoot(id)
	if err != nil {
		return nil, nil, err
	}
	// Validate every path before deleting anything, then remove the origin last
	// so a failed removal can be retried without losing the Docker provenance.
	var paths []string
	err = fs.WalkDir(artifact.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "." || path == "docker-origin.json" {
			return nil
		}
		parts := strings.Split(path, "/")
		switch {
		case (path == "project.json" || path == "compose.json") && entry.Type().IsRegular():
		case path == "certificates" && entry.IsDir():
		case len(parts) == 2 && parts[0] == "certificates" && managedID.MatchString(parts[1]) && entry.IsDir():
		case len(parts) == 3 && parts[0] == "certificates" && managedID.MatchString(parts[1]) && entry.Type().IsRegular() &&
			(parts[2] == "tls.crt" || parts[2] == "tls.key" || parts[2] == "ca.pem"):
		default:
			return fmt.Errorf("unrecognized artifact entry %q", path)
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		_ = artifact.Close()
		return nil, nil, err
	}
	return artifact, paths, nil
}

func removeManagedArtifact(root *os.Root, dir, id string) error {
	artifact, paths, err := openPrunableArtifact(root, dir, id)
	if err != nil {
		return err
	}
	slices.Reverse(paths)
	for _, path := range append(paths, "docker-origin.json") {
		if err := artifact.Remove(filepath.FromSlash(path)); err != nil {
			_ = artifact.Close()
			return err
		}
	}
	if err := artifact.Close(); err != nil {
		return err
	}
	return root.Remove(id)
}
