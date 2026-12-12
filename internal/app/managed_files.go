package app

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/consumer"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

const managedFileManifestName = consumer.ManifestName

type managedFileManifest = consumer.Manifest
type managedFileGeneration = consumer.Generation

func checkFileDirectory(path string) error {
	resolved, err := fileio.ResolvedPath(path)
	if err != nil {
		return err
	}
	if !fileio.SamePath(path, resolved) {
		return fmt.Errorf("file target directory %q must not redirect", path)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("file target path %q must be a directory", path)
	}
	return nil
}

func (s managedStore) checkManagedFileTarget(dir string, previous *managed.Deployment) error {
	if previous != nil && previous.FileDirectory != "" && !fileio.SamePath(previous.FileDirectory, dir) {
		return fmt.Errorf("retire this project's file consumers and unregister it before changing file_target")
	}
	if dir == "" {
		return nil
	}
	if previous != nil && previous.ComposeFile != "" {
		return fmt.Errorf("unregister the active Compose project before switching to file_target")
	}
	stateRoot := filepath.Dir(filepath.Dir(s.dir))
	if fileio.PathInside(stateRoot, dir) || fileio.PathInside(dir, stateRoot) {
		return fmt.Errorf("file_target must be separate from the managed state directory")
	}
	return nil
}

func (s managedStore) updateFileManifest(dir, project string, create bool, update func(*managedFileManifest) error) error {
	if err := checkFileDirectory(dir); err != nil {
		return err
	}
	if !create {
		if _, err := os.Stat(dir); err != nil {
			return err
		}
	} else if err := checkUnclaimedFileTarget(dir); err != nil {
		return err
	}
	unlock, err := lockCAState(filepath.Join(dir, ".mkcert.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(dir, managedFileManifestName)
	var manifest managedFileManifest
	if err := readCAState(path, &manifest); err != nil {
		if !create || !errors.Is(err, os.ErrNotExist) {
			return err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) != 1 || entries[0].Name() != ".mkcert.lock" {
			return fmt.Errorf("file_target %q must be empty when first claimed", dir)
		}
		manifest = managedFileManifest{Version: 1, Project: project, Owner: s.fileOwner(project), Phase: "inactive"}
	} else if !s.ownsFileManifest(&manifest, project) {
		return fmt.Errorf("file_target %q belongs to another project or managed authority", dir)
	} else if update == nil {
		return nil
	}
	if update != nil {
		if err := update(&manifest); err != nil {
			return err
		}
	}
	return writeCAState(path, &manifest)
}

func (s managedStore) fileOwner(project string) string {
	ownerDir := s.ownerDir
	if ownerDir == "" {
		ownerDir = s.dir
	}
	return certificate.Fingerprint([]byte(ownerDir + "\x00" + project))
}

func (s managedStore) ownsFileManifest(m *managedFileManifest, project string) bool {
	return m.Version == 1 && m.Project == project && m.Owner == s.fileOwner(project)
}

func (s managedStore) matchesActiveFileManifest(m *managedFileManifest, project string, g *managedFileGeneration) bool {
	return s.ownsFileManifest(m, project) && m.Phase == "active" && m.Staged == nil && reflect.DeepEqual(m.Active, g)
}

func matchesPendingGeneration(m *managedFileManifest, plan, phase string, g *managedFileGeneration) bool {
	return m.Plan == plan && m.Phase == phase && reflect.DeepEqual(m.Staged, g)
}

func (s managedStore) inspectPublishedFile(id string, out managed.FileOutput, d *managed.Deployment) error {
	if err := checkFileDirectory(out.Directory); err != nil {
		return err
	}
	var m managedFileManifest
	if err := readCAState(filepath.Join(out.Directory, managedFileManifestName), &m); err != nil {
		return err
	}
	g, err := s.publishFileGeneration(out.Directory, fileView(d, out), false)
	if err != nil {
		return err
	}
	if !s.matchesActiveFileManifest(&m, id, g) {
		return fmt.Errorf("active file manifest differs from deployment")
	}
	return nil
}

func (s managedStore) inspectNewFileTarget(dir, project string) error {
	var m managedFileManifest
	err := readCAState(filepath.Join(dir, managedFileManifestName), &m)
	if errors.Is(err, os.ErrNotExist) {
		return checkUnclaimedFileTarget(dir)
	}
	if err != nil {
		return err
	}
	if !s.ownsFileManifest(&m, project) {
		return fmt.Errorf("file_target %q belongs to another project or managed authority", dir)
	}
	return nil
}

func checkUnclaimedFileTarget(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, managedFileManifestName)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != ".mkcert.lock" && entry.Name() != managedFileManifestName {
			return fmt.Errorf("file_target %q must be empty when first claimed", dir)
		}
	}
	return nil
}

func fileGeneration(d *managed.Deployment) *managedFileGeneration {
	return consumer.NewGeneration(d.Artifact, d.Leaves)
}

func (s managedStore) publishFileGeneration(dir string, d *managed.Deployment, materialize bool) (*managedFileGeneration, error) {
	if d == nil || d.FileDirectory == "" {
		return nil, nil
	}
	if !fileio.SamePath(dir, d.FileDirectory) || !validManagedDeployment(d) {
		return nil, fmt.Errorf("file generation does not match file_target")
	}
	bundle, err := s.applicationTrustBundle([]string{d.Issuer})
	if err != nil {
		return nil, err
	}
	g := fileGeneration(d)
	parent := filepath.Join(dir, "generations")
	dest := filepath.Join(parent, d.Artifact)
	if err := checkFileDirectory(parent); err != nil {
		return nil, err
	}
	if err := checkFileDirectory(dest); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(dest); materialize && errors.Is(err, os.ErrNotExist) {
		if err := s.copyFileGeneration(parent, dest, d, bundle); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	actual, err := readManagedFile(filepath.Join(dir, g.CAFile))
	if err != nil || !bytes.Equal(bundle, actual) {
		return nil, fmt.Errorf("public CA bundle for file deployment %q changed or is unavailable", d.Artifact)
	}
	for id, files := range g.Certificates {
		cert := filepath.Join(dir, files.CertFile)
		if err := checkFileDirectory(filepath.Dir(cert)); err != nil {
			return nil, err
		}
		pair, reason, err := readPEMPair([]string{cert, filepath.Join(dir, files.KeyFile)})
		if err != nil || reason != "" || certificate.Fingerprint(pair.Leaf.Raw) != files.Leaf {
			return nil, fmt.Errorf("PEM pair %q for file deployment %q changed or is unavailable", id, d.Artifact)
		}
	}
	return g, nil
}

func (s managedStore) copyFileGeneration(parent, dest string, d *managed.Deployment, bundle []byte) error {
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for id := range d.Leaves {
		source := s.certificateOutput(d.CertificateArtifact(id), id)
		output := certificateOutput{format: formatPEMPair, file: filepath.Join(tmp, id, "tls.crt"), keyFile: filepath.Join(tmp, id, "tls.key")}
		if err := copyManagedPEM(source.paths(), output); err != nil {
			return err
		}
	}
	if err := fileio.WriteFiles([]fileio.Output{{Path: filepath.Join(tmp, "ca.pem"), Data: bundle, Mode: 0644}}); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

func (s managedStore) stageFileManifest(p *managedPlan, target *managed.Deployment, phase string) error {
	dir := p.Deployment.FileDirectory
	return s.updateFileManifest(dir, p.Project, false, func(m *managedFileManifest) error {
		g, err := s.publishFileGeneration(dir, target, phase == "staged")
		if err != nil {
			return err
		}
		m.Plan, m.Phase, m.Staged = p.ID, phase, g
		return nil
	})
}

func (s managedStore) finalizeFileManifest(p *managedPlan, target *managed.Deployment, phase string) error {
	dir := p.Deployment.FileDirectory
	return s.updateFileManifest(dir, p.Project, false, func(m *managedFileManifest) error {
		g, err := s.publishFileGeneration(dir, target, false)
		if err != nil {
			return err
		}
		final := "inactive"
		if g != nil {
			final = "active"
		}
		if m.Plan == p.ID && m.Phase == final && reflect.DeepEqual(m.Active, g) && m.Staged == nil {
			return nil
		}
		if !matchesPendingGeneration(m, p.ID, phase, g) {
			return fmt.Errorf("file deployment manifest no longer matches plan %s", p.ID)
		}
		m.Phase, m.Active, m.Staged = final, g, nil
		return nil
	})
}
