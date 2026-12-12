package app

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/truststore"
)

const managedMarker = ".mkcert-managed-v2"

type managedStore struct {
	ownerDir string
	dir      string
	docker   *managedDocker
	batch    *resourceIndex
}

func newOperationID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func openManagedStore(path, id string, create bool) (managedStore, error) {
	path, err := fileio.ResolvedPath(path)
	if err != nil {
		return managedStore{}, err
	}
	store := managedStore{dir: filepath.Join(path, "authorities", id)}
	if create {
		if err := os.MkdirAll(store.dir, 0700); err != nil {
			return managedStore{}, err
		}
	}
	dir, err := fileio.ResolvedPath(store.dir)
	if err != nil {
		return managedStore{}, err
	}
	if !fileio.SamePath(dir, store.dir) {
		return managedStore{}, fmt.Errorf("managed authority directory must not redirect")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return managedStore{}, err
	}
	if !info.IsDir() {
		return managedStore{}, fmt.Errorf("managed authority path is not a directory")
	}
	return store, nil
}

func (s managedStore) loadIndex() (managed.Authority, error) {
	var state managed.Authority
	if err := readCAState(filepath.Join(s.dir, "authority.json"), &state); err != nil {
		return state, err
	}
	if state.Version == 3 {
		if state.Projects != nil {
			return state, fmt.Errorf("unexpected inline v3 registry")
		}
		for id, hash := range state.ProjectRefs {
			if !managedID.MatchString(id) || !managedFingerprint(hash) {
				return state, fmt.Errorf("invalid project snapshot reference")
			}
		}
	}
	if state.Migration != nil && (state.Version != 3 || !filepath.IsAbs(state.Migration.Source) || !fileio.SamePath(state.Migration.Destination, s.dir)) {
		return state, fmt.Errorf("invalid migration record")
	}
	if state.Version == 3 && (state.Epoch == 0 || state.RegistryRevision == 0 || state.Project != nil || state.Deployment != nil) {
		return state, fmt.Errorf("invalid v3 authority")
	}
	if (state.Version != 1 && state.Version != 3) || state.ID != filepath.Base(s.dir) || state.Revision == 0 || !managedFingerprint(state.Current) ||
		(state.Next != "" && !managedFingerprint(state.Next)) || (state.Previous != "" && !managedFingerprint(state.Previous)) ||
		(state.Pending != "" && !operationID.MatchString(state.Pending)) || (state.Last != "" && !operationID.MatchString(state.Last)) ||
		(state.Previous != "" && state.Next != "") || state.Next == state.Current || state.Previous == state.Current {
		return state, fmt.Errorf("invalid managed authority state")
	}
	if state.Project != nil && (!managedID.MatchString(state.Project.ID) || !filepath.IsAbs(state.Project.Config) || !managedFingerprint(state.Project.Digest)) {
		return state, fmt.Errorf("invalid managed project registration")
	}
	if state.Deployment != nil && (state.Project == nil || !validManagedDeployment(state.Deployment)) {
		return state, fmt.Errorf("invalid managed deployment")
	}
	if len(state.Projects) != 0 && (state.Project != nil || (state.Version == 1 && len(state.Projects) < 2)) {
		return state, fmt.Errorf("invalid managed project registry")
	}
	for id, project := range state.Projects {
		if err := validateSlot(state.Version, id, project); err != nil {
			return state, err
		}
	}
	return state, nil
}

func validateSlot(version int, id string, project managed.ProjectState) error {
	if version == 3 && (project.Revision == 0 || (project.Pending != "" && !operationID.MatchString(project.Pending)) || (project.Last != "" && !operationID.MatchString(project.Last))) {
		return fmt.Errorf("invalid state for project %q", id)
	}
	entry := project.Registration
	if !managedID.MatchString(id) || id != entry.ID || !filepath.IsAbs(entry.Config) || !managedFingerprint(entry.Digest) ||
		(project.Deployment != nil && !validManagedDeployment(project.Deployment)) {
		return fmt.Errorf("invalid managed project registration %q", id)
	}
	return nil
}

func (s managedStore) readSlot(id, hash string) (managed.ProjectState, error) {
	var slot managed.ProjectState
	if err := readCAState(s.projectSnapshot(id, hash), &slot); err != nil {
		return slot, fmt.Errorf("project snapshot %q unavailable: %v", id, err)
	}
	data, err := json.Marshal(slot)
	if err != nil || certificate.Fingerprint(data) != hash {
		return slot, fmt.Errorf("project snapshot %q differs from its revision", id)
	}
	return slot, validateSlot(3, id, slot)
}

func (s managedStore) load() (managed.Authority, error) { return s.loadProjects("") }

// An empty selection materializes the full registry for public reports and CA operations.
func (s managedStore) loadProjects(project string) (managed.Authority, error) {
	state, err := s.loadIndex()
	if err != nil {
		return state, err
	}
	return s.materialize(state, project)
}

func (s managedStore) materialize(state managed.Authority, project string) (managed.Authority, error) {
	if state.Version != 3 {
		if project != "" {
			return state, fmt.Errorf("project snapshots require v3 state")
		}
		return state, nil
	}
	state.Projects = make(map[string]managed.ProjectState)
	if project != "" {
		hash, ok := state.ProjectRefs[project]
		if !ok {
			return state, fmt.Errorf("project %q unavailable", project)
		}
		slot, err := s.readSlot(project, hash)
		if err != nil {
			return state, err
		}
		state.Projects[project] = slot
		return state, nil
	}
	for id, hash := range state.ProjectRefs {
		slot, err := s.readSlot(id, hash)
		if err != nil {
			return state, err
		}
		state.Projects[id] = slot
	}
	return state, nil
}

func managedFingerprint(value string) bool {
	normalized, err := parseFingerprint(value)
	return err == nil && normalized == value
}

func validManagedDeployment(d *managed.Deployment) bool {
	for _, out := range d.Outputs {
		if !managedID.MatchString(out.ID) || !filepath.IsAbs(out.Directory) || len(out.Certificates) == 0 {
			return false
		}
		for _, id := range out.Certificates {
			if !managedID.MatchString(id) || !managedFingerprint(d.Leaves[id]) {
				return false
			}
		}
	}
	if d.FileDirectory != "" {
		for id, leaf := range d.Leaves {
			if !managedID.MatchString(id) || !managedFingerprint(leaf) {
				return false
			}
		}
	}
	for id, artifact := range d.CertificateArtifacts {
		if !managedID.MatchString(id) || !managedFingerprint(d.Leaves[id]) || !operationID.MatchString(artifact) {
			return false
		}
	}
	return operationID.MatchString(d.Artifact) && managedFingerprint(d.Issuer) && managedFingerprint(d.ProjectDigest) &&
		(d.FileDirectory == "" || (d.ComposeFile == "" && filepath.IsAbs(d.FileDirectory))) &&
		len(d.Leaves) > 0 && (d.ComposeFile == "" || (filepath.IsAbs(d.ComposeFile) && composeServiceName.MatchString(d.ComposeName) && managedFingerprint(d.ComposeDigest)))
}

func (s managedStore) projectSnapshot(id, hash string) string {
	return filepath.Join(s.dir, "projects", id, hash+".json")
}

// Publish an immutable project snapshot before swapping the authority index.
// Readers holding the prior index can finish without taking the publication lock.
func (s managedStore) save(state *managed.Authority) error {
	changed := slices.Collect(maps.Keys(state.Projects))
	for id := range state.ProjectRefs {
		if _, ok := state.Projects[id]; !ok {
			changed = append(changed, id)
		}
	}
	return s.saveChanges(state, changed...)
}

// Only explicitly changed slots are serialized. Unloaded slots retain their
// references. A removed slot must be explicitly listed too.
func (s managedStore) saveChanges(state *managed.Authority, changed ...string) error {
	index := *state
	if state.Version == 3 {
		index.Projects = nil
		index.ProjectRefs = maps.Clone(state.ProjectRefs)
		if index.ProjectRefs == nil {
			index.ProjectRefs = make(map[string]string)
		}
		for _, id := range changed {
			slot, ok := state.Projects[id]
			if !ok {
				delete(index.ProjectRefs, id)
				continue
			}
			if !managedID.MatchString(id) {
				return fmt.Errorf("invalid project ID")
			}
			data, err := json.Marshal(slot)
			if err != nil {
				return err
			}
			hash := certificate.Fingerprint(data)
			index.ProjectRefs[id] = hash
			if state.ProjectRefs[id] == hash {
				continue
			}
			path := s.projectSnapshot(id, hash)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return err
			}
			if err := writeCAState(path, &slot); err != nil {
				return err
			}
		}
	}
	if err := writeCAState(filepath.Join(s.dir, "authority.json"), &index); err != nil {
		return err
	}
	state.ProjectRefs = index.ProjectRefs
	return nil
}

func (s managedStore) keyDir(sha string) string {
	return filepath.Join(s.dir, "roots", sha)
}

func (s managedStore) trustPath(sha string) string {
	return filepath.Join(s.dir, "trust", sha+".json")
}

func (s managedStore) certificate(sha string, sign bool) (*x509.Certificate, error) {
	if !managedFingerprint(sha) {
		return nil, fmt.Errorf("invalid or unavailable CA generation")
	}
	return rotationCA(s.keyDir(sha), sha, sign, sign)
}

func rejectManagedCAROOT(dir string) error {
	if dir == "" {
		return nil
	}
	_, err := os.Lstat(filepath.Join(dir, managedMarker))
	if err == nil {
		return fmt.Errorf("use mkcert managed to access this CA generation")
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s managedStore) createRoot(ecdsa bool) (string, error) {
	tmp, err := os.MkdirTemp(s.dir, "ca-stage-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	m := &mkcert{CAROOT: tmp, ecdsa: ecdsa}
	if _, err := m.initializeCA(); err != nil {
		return "", err
	}
	return s.copyRoot(tmp, "", true)
}

func (s managedStore) copyRoot(from, expected string, private bool) (string, error) {
	ca, err := rotationCA(from, expected, private, private)
	if err != nil {
		return "", err
	}
	sha := certificate.Fingerprint(ca.Raw)
	dir := s.keyDir(sha)
	if _, err := os.Stat(dir); err == nil {
		_, err := s.certificate(sha, private)
		return sha, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	tmp, err := os.MkdirTemp(s.dir, "ca-copy-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	files := []fileio.Output{
		{Path: filepath.Join(tmp, managedMarker), Data: []byte("mkcert managed v2\n"), Mode: 0600},
		{Path: filepath.Join(tmp, rootName), Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), Mode: 0644},
	}
	if private {
		data, err := readManagedFile(filepath.Join(from, rootKeyName))
		if err != nil {
			return "", err
		}
		files = append(files, fileio.Output{Path: filepath.Join(tmp, rootKeyName), Data: data, Mode: 0600, Private: true})
	}
	if err := fileio.WriteFiles(files); err != nil {
		return "", err
	}
	if _, err := rotationCA(tmp, sha, private, private); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return "", err
	}
	return sha, os.Rename(tmp, dir)
}

func readManagedFile(path string) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCAStateSize+1))
	if err == nil && len(data) > maxCAStateSize {
		err = fmt.Errorf("file %q exceeds the managed input size limit", path)
	}
	return data, err
}

func (s managedStore) initialize(source string, ecdsa, legacy bool, report *managedReport) error {
	for _, name := range []string{rootName, rootKeyName, rotationStateName} {
		if _, err := os.Lstat(filepath.Join(s.dir, name)); err == nil {
			return fmt.Errorf("managed authority directory already contains legacy CA files")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := fileio.WriteFiles([]fileio.Output{{
		Path: filepath.Join(s.dir, managedMarker), Data: []byte("mkcert managed v2\n"), Mode: 0600,
	}}); err != nil {
		return err
	}
	state := managed.Authority{Version: 1, ID: filepath.Base(s.dir), Revision: 1, Location: make(map[string][]truststore.Location)}
	var err error
	if !legacy {
		state.Version, state.Epoch, state.RegistryRevision = 3, 1, 1
	}
	if source == "" {
		state.Current, err = s.createRoot(ecdsa)
	} else {
		err = s.importAuthority(source, &state)
	}
	if err != nil {
		return err
	}
	if err := s.save(&state); err != nil {
		return err
	}
	report.State = &state
	return nil
}

func (s managedStore) importAuthority(source string, state *managed.Authority) error {
	base, err := fileio.ResolvedPath(source)
	if err != nil {
		return err
	}
	if fileio.SamePath(base, s.dir) || fileio.PathInside(s.dir, base) {
		return fmt.Errorf("legacy CA must be outside the managed authority directory")
	}
	initial, err := resolveActiveCA(base)
	if err != nil {
		return err
	}
	if _, err := os.Stat(initial.dir); err != nil {
		return err
	}
	return initial.withCurrentIssuerForImport(func(current caSelection) error {
		for _, rotation := range current.rotations {
			if rotation.Phase != "retired" {
				return fmt.Errorf("finish the legacy CA rotation before importing it")
			}
			for _, past := range rotation.History {
				sha, err := s.copyRoot(past.OldDir, past.OldSHA256, false)
				if err != nil {
					return err
				}
				state.History = append(state.History, sha)
			}
			sha, err := s.copyRoot(rotation.OldDir, rotation.OldSHA256, false)
			if err != nil {
				return err
			}
			state.History = append(state.History, sha)
		}
		if err := checkLegacyDeploymentJournals(current.baseDir); err != nil {
			return err
		}
		m := &mkcert{CAROOT: current.dir}
		if _, err := m.loadPublicCA(false); err != nil {
			return err
		}
		if m.caCert == nil {
			return fmt.Errorf("legacy CA has no public certificate")
		}
		state.Current, err = s.copyRoot(current.dir, certificate.Fingerprint(m.caCert.Raw), true)
		if err != nil {
			return err
		}
		if err := s.importTrust(state); err != nil {
			return err
		}
		if len(current.rotations) > 0 {
			last := current.rotations[len(current.rotations)-1]
			state.Location[state.Current] = appendUniqueLocations(state.Location[state.Current], last.Verified)
		}
		return nil
	})
}

func (c caSelection) withCurrentIssuerForImport(use func(caSelection) error) error {
	m := &mkcert{CAROOT: c.dir}
	found, err := m.loadPublicCA(false)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("legacy CA certificate is missing")
	}
	return c.withCurrentIssuer(m.caCert, func() error {
		unlock, err := lockCAState(filepath.Join(c.dir, caLockName))
		if err != nil {
			return err
		}
		defer unlock()
		return use(c)
	})
}

func checkLegacyDeploymentJournals(base string) error {
	root := filepath.Join(base, ".mkcert-deploy")
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := os.Lstat(filepath.Join(root, entry.Name(), "journal.json")); err == nil {
			return fmt.Errorf("recover legacy Compose deployment %q before importing", entry.Name())
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s managedStore) importTrust(state *managed.Authority) error {
	path, err := publicTrustReceiptPath(state.Current)
	if err != nil {
		return err
	}
	unlock, err := lockCAState(filepath.Join(filepath.Dir(path), ".mkcert-trust.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	receipt, _, err := loadTrustReceipt(path, state.Current)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range receipt.Entries {
		if entry.State == "owned" {
			state.Location[state.Current] = append(state.Location[state.Current], entry.Location)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.trustPath(state.Current)), 0700); err != nil {
		return err
	}
	return writeCAState(s.trustPath(state.Current), receipt)
}

func appendUniqueLocations(list, extra []truststore.Location) []truststore.Location {
	for _, loc := range extra {
		if !slices.Contains(list, loc) {
			list = append(list, loc)
		}
	}
	return list
}

func (s managedStore) prepareCA(state *managed.Authority, ecdsa bool) error {
	if state.Next != "" || state.Previous != "" {
		return fmt.Errorf("finish or roll back the current CA rotation first")
	}
	ids := state.ProjectIDs()
	if len(ids) == 0 {
		return fmt.Errorf("register a managed project first")
	}
	for _, id := range ids {
		project, err := s.registeredProject(*state, id)
		if err != nil {
			return fmt.Errorf("project %q: %w", id, err)
		}
		if project.config.Rollout != nil && len(project.config.MTLSCertificates()) > 0 && state.LookupProject(id).Deployment != nil {
			return fmt.Errorf("project %q requires whole-project mTLS overlap; register without rollout before rotating", id)
		}
		if err := project.retirementCoverage(); err != nil {
			return fmt.Errorf("project %q: %w", id, err)
		}
	}
	sha, err := s.createRoot(ecdsa)
	if err != nil {
		return err
	}
	state.Next = sha
	state.Revision++
	if state.Version == 3 {
		state.Epoch++
	}
	return s.saveChanges(state)
}

func (s managedStore) activateCA(state *managed.Authority) error {
	if state.Next == "" {
		return fmt.Errorf("prepare a next CA before activation")
	}
	if _, err := s.verifyNextTrust(state.Next, state.Location[state.Current]); err != nil {
		return err
	}
	state.Previous, state.Current, state.Next = state.Current, state.Next, ""
	state.Revision++
	if state.Version == 3 {
		state.Epoch++
	}
	return s.saveChanges(state)
}

func (s managedStore) rollbackCA(state *managed.Authority) error {
	switch {
	case state.Next != "":
		state.Next = ""
	case state.Previous != "":
		for _, id := range state.ProjectIDs() {
			if d := state.LookupProject(id).Deployment; d != nil && d.Issuer != state.Previous {
				return fmt.Errorf("roll back project %q before switching the CA back", id)
			}
		}
		state.Current, state.Previous = state.Previous, ""
	default:
		return fmt.Errorf("there is no CA rotation to roll back")
	}
	state.Revision++
	if state.Version == 3 {
		state.Epoch++
	}
	return s.saveChanges(state)
}

func (s managedStore) verifyNextTrust(sha string, required []truststore.Location) (*x509.Certificate, error) {
	ca, err := s.certificate(sha, true)
	if err != nil {
		return nil, err
	}
	selection := make(truststore.Selection)
	for _, loc := range required {
		selection[loc.Store] = true
	}
	for _, result := range inspectRotationLocations(ca, selection, required) {
		if slices.Contains(required, truststore.Location{Store: result.Store, Path: result.Path}) && (result.Trusted == nil || !*result.Trusted) {
			return nil, fmt.Errorf("next CA is not trusted in %s %q", result.Store, result.Path)
		}
	}
	return ca, nil
}

func (s managedStore) trustCA(state *managed.Authority, generation, stores string, report *managedReport) error {
	hash := state.Current
	if generation == "next" {
		hash = state.Next
	}
	ca, err := s.certificate(hash, false)
	if err != nil {
		return err
	}
	selection, err := truststore.ParseStores(stores)
	if err != nil {
		return err
	}
	if len(selection) == 0 {
		return fmt.Errorf("select at least one trust store")
	}
	result, err := changePublicTrustAt(s.trustPath(hash), hash, ca, selection, false, nil)
	report.Trust = &result
	if state.Location == nil {
		state.Location = make(map[string][]truststore.Location)
	}
	var verified []truststore.Location
	for _, row := range result.Stores {
		if row.Trusted != nil && *row.Trusted {
			verified = append(verified, truststore.Location{Store: row.Store, Path: row.Path})
		}
	}
	state.Location[hash] = appendUniqueLocations(state.Location[hash], verified)
	state.Revision++
	if state.Version == 3 {
		state.Epoch++
	}
	return errors.Join(err, s.saveChanges(state))
}

func (s managedStore) exportRoots(state managed.Authority, out string, overlap bool) error {
	hashes := []string{state.Current}
	if overlap {
		if state.Next != "" {
			hashes = append(hashes, state.Next)
		} else if state.Previous != "" {
			hashes = append(hashes, state.Previous)
		}
	}
	var data []byte
	for _, sha := range hashes {
		ca, err := s.certificate(sha, false)
		if err != nil {
			return err
		}
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
	}
	path, err := fileio.ResolvedPath(out)
	if err != nil {
		return err
	}
	if fileio.PathInside(filepath.Dir(s.dir), path) || fileio.SamePath(filepath.Base(path), rootKeyName) {
		return fmt.Errorf("export output must be outside managed authority directories and must not be a CA key file")
	}
	return fileio.WriteFiles([]fileio.Output{{Path: path, Mode: 0644, Data: data}})
}
