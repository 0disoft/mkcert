package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

type managedMigration struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Revision    uint64 `json:"revision"`
	Token       string `json:"token"`
}
type revertedAuthority struct {
	Reverted managedMigration `json:"reverted"`
}

type frozenAuthority struct {
	Stage    string           `json:"stage"`
	Transfer managedMigration `json:"transfer"`
	Original managedAuthority `json:"original"`
}

func (s managedStore) verifyMigration(a managedAuthority) error {
	if a.Pending != "" || a.pendingFor("") != "" || a.Next != "" || a.Previous != "" {
		return fmt.Errorf("finish pending plans and CA rotation before upgrading")
	}
	if _, err := s.certificate(a.Current, true); err != nil {
		return err
	}
	protected, err := s.protectedArtifacts(a)
	if err != nil {
		return err
	}
	plans, err := s.maintenancePlans()
	if err != nil {
		return err
	}
	verified := make(map[string]bool)
	verify := func(d *managedDeployment) error {
		if d == nil || verified[d.Artifact] {
			return nil
		}
		config, err := s.deploymentManifest(*d)
		if err != nil {
			return err
		}
		root, err := s.certificate(d.Issuer, false)
		if err != nil {
			return err
		}
		if err := s.verifyArtifact(*d, config, root); err != nil {
			return err
		}
		verified[d.Artifact] = true
		return nil
	}
	for _, plan := range plans {
		for _, d := range []*managedDeployment{plan.Previous, plan.Overlap} {
			if d != nil && protected[d.Artifact] != "" {
				if err := verify(d); err != nil {
					return fmt.Errorf("rollback artifact %s: %w", d.Artifact, err)
				}
			}
		}
	}
	for _, id := range a.projectIDs() {
		if _, err := s.registeredProject(a, id); err != nil {
			return fmt.Errorf("project %q: %w", id, err)
		}
		d := a.project(id).Deployment
		if d == nil {
			continue
		}
		if err := verify(d); err != nil {
			return err
		}
		for _, out := range d.fileOutputs() {
			var m managedFileManifest
			err := readCAState(filepath.Join(out.Directory, managedFileManifestName), &m)
			if err != nil {
				return err
			}
			owner := s.ownerDir
			if owner == "" {
				owner = s.dir
			}
			view := fileView(d, out)
			if m.Version != 1 || m.Project != id || m.Owner != fingerprint([]byte(owner+"\x00"+id)) || m.Phase != "active" || m.Staged != nil || !reflect.DeepEqual(m.Active, fileGeneration(view)) {
				return fmt.Errorf("file manifest for %q does not match its active deployment", id)
			}
			if _, err := s.publishFileGeneration(out.Directory, view, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s managedStore) upgrade(ctx context.Context, c managedCommand, report *managedReport) error {
	unlock, err := lockCAStateContext(ctx, filepath.Join(s.dir, "lock"))
	if err != nil {
		return err
	}
	defer unlock()
	statePath := filepath.Join(s.dir, "authority.json")
	a, err := s.load()
	if err != nil {
		var frozen frozenAuthority
		if readCAState(statePath, &frozen) != nil || frozen.Transfer.Source != s.dir || frozen.Original.Version != 1 || !operationID.MatchString(frozen.Transfer.Token) {
			return err
		}
		if c.revert {
			var receipt revertedAuthority
			if err := readCAState(filepath.Join(frozen.Transfer.Destination, "authority.json"), &receipt); err != nil || receipt.Reverted != frozen.Transfer {
				return fmt.Errorf("use --revert on the migrated authority")
			}
			report.State = &frozen.Original
			return s.save(&frozen.Original)
		}
		if c.out == "" {
			return fmt.Errorf("authority migrated to %s; use --verify or --revert there", frozen.Transfer.Destination)
		}
		return finishTransfer(frozen, c, report)
	}
	report.State = &a
	if c.verifyUpgrade || c.revert {
		if a.Version != 3 || a.Migration == nil {
			return fmt.Errorf("expected an upgraded v3 authority")
		}
		m := *a.Migration
		s.ownerDir = m.Source
		release, err := lockCAStateContext(ctx, filepath.Join(m.Source, "lock"))
		if err != nil {
			return err
		}
		defer release()
		var frozen frozenAuthority
		source := filepath.Join(m.Source, "authority.json")
		if err := readCAState(source, &frozen); err != nil {
			return err
		}
		if frozen.Transfer != m || a.ID != frozen.Original.ID {
			return fmt.Errorf("migration records differ")
		}
		if !c.revert {
			if a.Revision == m.Revision && (a.Current != frozen.Original.Current || !reflect.DeepEqual(a.projectIDs(), frozen.Original.projectIDs())) {
				return fmt.Errorf("migrated authority differs from original")
			}
			return s.verifyMigration(a)
		}
		if a.Revision != m.Revision || a.pendingFor("") != "" {
			return fmt.Errorf("cannot revert after a v3 change; restore deployments first")
		}
		if err := writeCAState(statePath, revertedAuthority{Reverted: m}); err != nil {
			return err
		}
		if err := writeCAState(source, &frozen.Original); err != nil {
			return errors.Join(err, s.save(&a))
		}
		report.State = &frozen.Original
		return nil
	}
	if a.Version != 1 {
		return fmt.Errorf("upgrade requires v2 state")
	}
	if err := s.verifyMigration(a); err != nil {
		return err
	}
	if c.renewCheck {
		return nil
	}
	target, err := resolvedPath(c.out)
	if err != nil {
		return err
	}
	base := filepath.Dir(filepath.Dir(s.dir))
	if pathInside(base, target) || pathInside(target, base) {
		return fmt.Errorf("upgrade needs a separate output root")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("upgrade output must not exist")
	}
	for _, slot := range a.projectRegistry() {
		if d := slot.Deployment; d != nil && d.FileDirectory != "" && (pathInside(d.FileDirectory, target) || pathInside(target, d.FileDirectory)) {
			return fmt.Errorf("upgrade output overlaps a file deployment")
		}
	}
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(target), ".mkcert-upgrade-")
	if err != nil {
		return err
	}
	defer func() {
		if stage != "" {
			_ = os.RemoveAll(stage)
		}
	}()
	dest, err := openManagedStore(stage, a.ID, true)
	if err != nil {
		return err
	}
	dest.ownerDir = s.dir
	m := managedMigration{Source: s.dir, Destination: filepath.Join(target, "authorities", a.ID), Revision: a.Revision, Token: newOperationID()}
	if err := s.copyForUpgrade(ctx, dest, m); err != nil {
		return err
	}
	next := a
	next.Version, next.Epoch, next.RegistryRevision = 3, 1, 1
	next.Last = ""
	registry := a.projectRegistry()
	next.Projects = make(map[string]managedProjectState)
	next.Project, next.Deployment = nil, nil
	for id, slot := range registry {
		slot.Revision = a.Revision
		next.Projects[id] = slot
	}
	if err := dest.verifyMigration(next); err != nil {
		return err
	}
	next.Migration = &m
	if err := dest.save(&next); err != nil {
		return err
	}
	frozen := frozenAuthority{Stage: stage, Transfer: m, Original: a}
	if err := writeCAState(statePath, &frozen); err != nil {
		return err
	}
	if err := os.Rename(stage, target); err != nil {
		return errors.Join(err, s.save(&a))
	}
	stage = ""
	report.State = &next
	return nil
}

func finishTransfer(frozen frozenAuthority, c managedCommand, report *managedReport) error {
	target, err := resolvedPath(c.out)
	if err != nil {
		return err
	}
	if filepath.Join(target, "authorities", c.authority) != frozen.Transfer.Destination {
		return fmt.Errorf("upgrade destination differs from the reserved path")
	}
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		if filepath.Dir(frozen.Stage) != filepath.Dir(target) || !strings.HasPrefix(filepath.Base(frozen.Stage), ".mkcert-upgrade-") {
			return fmt.Errorf("invalid migration staging directory")
		}
		var staged managedAuthority
		if err := readCAState(filepath.Join(frozen.Stage, "authorities", c.authority, "authority.json"), &staged); err != nil {
			return err
		}
		if staged.Migration == nil || *staged.Migration != frozen.Transfer {
			return fmt.Errorf("migration staging identity mismatch")
		}
		if err := os.Rename(frozen.Stage, target); err != nil {
			return err
		}
	}
	dest, err := openManagedStore(c.out, c.authority, false)
	if err != nil {
		return err
	}
	if dest.dir != frozen.Transfer.Destination {
		return fmt.Errorf("this authority already has a different migration destination")
	}
	a, err := dest.load()
	if err != nil {
		return err
	}
	if a.Migration == nil || *a.Migration != frozen.Transfer {
		return fmt.Errorf("incomplete migration")
	}
	report.State = &a
	return nil
}

func (s managedStore) copyForUpgrade(ctx context.Context, dest managedStore, m managedMigration) error {
	for _, name := range []string{managedMarker, "roots", "trust", "plans", "deployments"} {
		base := filepath.Join(s.dir, name)
		if _, err := os.Lstat(base); errors.Is(err, os.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(base, func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rel, err := filepath.Rel(s.dir, path)
			if err != nil {
				return err
			}
			target := filepath.Join(dest.dir, rel)
			if e.IsDir() {
				return os.MkdirAll(target, 0700)
			}
			if !e.Type().IsRegular() {
				return fmt.Errorf("unsupported migration entry %q", rel)
			}
			data, err := readManagedFile(path)
			if err != nil {
				return err
			}
			if name == "deployments" && e.Name() == "compose.json" {
				var conf struct {
					Services map[string]managedComposeService `json:"services"`
				}
				if err := readCAState(path, &conf); err != nil {
					return err
				}
				for _, service := range conf.Services {
					for i := range service.Volumes {
						volume := &service.Volumes[i]
						source := strings.ReplaceAll(volume.Source, "$$", "$")
						relative, err := filepath.Rel(s.dir, source)
						if err != nil || !filepath.IsLocal(relative) {
							return fmt.Errorf("unexpected Compose mount %q", source)
						}
						volume.Source = strings.ReplaceAll(filepath.Join(m.Destination, relative), "$", "$$")
					}
				}
				return writeCAState(target, conf)
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			return writeFiles([]outputFile{{path: target, data: data, mode: info.Mode().Perm() & 0755, private: e.Name() == rootKeyName || e.Name() == "tls.key"}})
		})
		if err != nil {
			return err
		}
	}
	return nil
}
