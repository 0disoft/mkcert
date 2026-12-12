package main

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
)

const managedMarker = ".mkcert-managed-v2"

type managedStore struct {
	ownerDir string
	dir      string
	docker   *managedDocker
}

type managedAuthority struct {
	ProjectRefs      map[string]string `json:"project_snapshots,omitempty"`
	Migration        *managedMigration `json:"migration,omitempty"`
	Epoch            uint64            `json:"ca_epoch,omitempty"`
	RegistryRevision uint64            `json:"registry_revision,omitempty"`

	Version    int                            `json:"schema_version"`
	ID         string                         `json:"ca_id"`
	Revision   uint64                         `json:"revision"`
	Current    string                         `json:"current_sha256"`
	Next       string                         `json:"next_sha256,omitempty"`
	Previous   string                         `json:"previous_sha256,omitempty"`
	History    []string                       `json:"history,omitempty"`
	Location   map[string][]trustLocation     `json:"verified_trust_locations,omitempty"`
	Project    *managedRegistration           `json:"project,omitempty"`
	Deployment *managedDeployment             `json:"deployment,omitempty"`
	Projects   map[string]managedProjectState `json:"projects,omitempty"`
	Pending    string                         `json:"pending_plan,omitempty"`
	Last       string                         `json:"last_completed_plan,omitempty"`
}

type managedProjectState struct {
	Revision     uint64              `json:"revision,omitempty"`
	Pending      string              `json:"pending_plan,omitempty"`
	Last         string              `json:"last_completed_plan,omitempty"`
	Resources    []string            `json:"reserved_resources,omitempty"`
	Registration managedRegistration `json:"registration"`
	Deployment   *managedDeployment  `json:"deployment,omitempty"`
}

func (a managedAuthority) projectRegistry() map[string]managedProjectState {
	if a.Project != nil {
		return map[string]managedProjectState{a.Project.ID: {Registration: *a.Project, Deployment: a.Deployment}}
	}
	return a.Projects
}

func (a managedAuthority) projectIDs() []string {
	return slices.Sorted(maps.Keys(a.projectRegistry()))
}

func (a managedAuthority) project(id string) managedProjectState {
	return a.projectRegistry()[id]
}

func (a *managedAuthority) setProject(p managedProjectState) {
	registry := a.projectRegistry()
	if registry == nil {
		registry = make(map[string]managedProjectState)
	}
	registry[p.Registration.ID] = p
	a.setProjectRegistry(registry)
}

func (a *managedAuthority) setProjectRegistry(registry map[string]managedProjectState) {
	// Keep the original wire formats for clients that read authority.json or status.
	a.Project, a.Deployment, a.Projects = nil, nil, nil
	if a.Version == 3 || len(registry) > 1 {
		a.Projects = registry
		return
	}
	for _, project := range registry {
		a.Project, a.Deployment = &project.Registration, project.Deployment
	}
}

type managedRegistration struct {
	ID     string `json:"id"`
	Config string `json:"config"`
	Digest string `json:"sha256"`
}

type managedDeployment struct {
	ComposeID            string              `json:"compose_id,omitempty"`
	Outputs              []managedFileOutput `json:"file_outputs,omitempty"`
	Artifact             string              `json:"artifact"`
	Issuer               string              `json:"issuer_sha256"`
	ComposeFile          string              `json:"compose_file,omitempty"`
	ComposeName          string              `json:"compose_name,omitempty"`
	ComposeDigest        string              `json:"compose_sha256,omitempty"`
	FileDirectory        string              `json:"file_directory,omitempty"`
	Services             []string            `json:"services,omitempty"`
	Leaves               map[string]string   `json:"leaves"`
	ProjectDigest        string              `json:"project_sha256"`
	TrustRoots           []string            `json:"application_trust_roots,omitempty"`
	Converged            bool                `json:"compose_converged,omitempty"`
	CertificateArtifacts map[string]string   `json:"certificate_artifacts,omitempty"`
}

func (d managedDeployment) certificateArtifact(id string) string {
	if artifact := d.CertificateArtifacts[id]; artifact != "" {
		return artifact
	}
	return d.Artifact
}

func newOperationID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func openManagedStore(path, id string, create bool) (managedStore, error) {
	path, err := resolvedPath(path)
	if err != nil {
		return managedStore{}, err
	}
	store := managedStore{dir: filepath.Join(path, "authorities", id)}
	if create {
		if err := os.MkdirAll(store.dir, 0700); err != nil {
			return managedStore{}, err
		}
	}
	dir, err := resolvedPath(store.dir)
	if err != nil {
		return managedStore{}, err
	}
	if !samePath(dir, store.dir) {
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

func (s managedStore) load() (managedAuthority, error) {
	var state managedAuthority
	if err := readCAState(filepath.Join(s.dir, "authority.json"), &state); err != nil {
		return state, err
	}
	if state.Version == 3 {
		if state.Projects != nil {
			return state, fmt.Errorf("unexpected inline v3 registry")
		}
		state.Projects = make(map[string]managedProjectState, len(state.ProjectRefs))
		for id, hash := range state.ProjectRefs {
			if !managedID.MatchString(id) || !managedFingerprint(hash) {
				return state, fmt.Errorf("invalid project snapshot reference")
			}
			var slot managedProjectState
			if err := readCAState(s.projectSnapshot(id, hash), &slot); err != nil {
				return state, fmt.Errorf("project snapshot %q unavailable: %v", id, err)
			}
			data, err := json.Marshal(slot)
			if err != nil || fingerprint(data) != hash {
				return state, fmt.Errorf("project snapshot %q differs from its revision", id)
			}
			state.Projects[id] = slot
		}
	}
	if state.Migration != nil && (state.Version != 3 || !filepath.IsAbs(state.Migration.Source) || !samePath(state.Migration.Destination, s.dir)) {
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
		if state.Version == 3 && (project.Revision == 0 || (project.Pending != "" && !operationID.MatchString(project.Pending)) || (project.Last != "" && !operationID.MatchString(project.Last))) {
			return state, fmt.Errorf("invalid state for project %q", id)
		}
		entry := project.Registration
		if !managedID.MatchString(id) || id != entry.ID || !filepath.IsAbs(entry.Config) || !managedFingerprint(entry.Digest) ||
			(project.Deployment != nil && !validManagedDeployment(project.Deployment)) {
			return state, fmt.Errorf("invalid managed project registration %q", id)
		}
	}
	return state, nil
}

func managedFingerprint(value string) bool {
	normalized, err := parseFingerprint(value)
	return err == nil && normalized == value
}

func validManagedDeployment(d *managedDeployment) bool {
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
func (s managedStore) save(state *managedAuthority) error {
	index := *state
	if state.Version == 3 {
		index.Projects = nil
		index.ProjectRefs = make(map[string]string, len(state.Projects))
		for id, slot := range state.Projects {
			if !managedID.MatchString(id) {
				return fmt.Errorf("invalid project ID")
			}
			data, err := json.Marshal(slot)
			if err != nil {
				return err
			}
			hash := fingerprint(data)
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
	sha := fingerprint(ca.Raw)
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
	files := []outputFile{
		{path: filepath.Join(tmp, managedMarker), data: []byte("mkcert managed v2\n"), mode: 0600},
		{path: filepath.Join(tmp, rootName), data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), mode: 0644},
	}
	if private {
		data, err := readManagedFile(filepath.Join(from, rootKeyName))
		if err != nil {
			return "", err
		}
		files = append(files, outputFile{path: filepath.Join(tmp, rootKeyName), data: data, mode: 0600, private: true})
	}
	if err := writeFiles(files); err != nil {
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
	if err := writeFiles([]outputFile{{
		path: filepath.Join(s.dir, managedMarker), data: []byte("mkcert managed v2\n"), mode: 0600,
	}}); err != nil {
		return err
	}
	state := managedAuthority{Version: 1, ID: filepath.Base(s.dir), Revision: 1, Location: make(map[string][]trustLocation)}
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

func (s managedStore) importAuthority(source string, state *managedAuthority) error {
	base, err := resolvedPath(source)
	if err != nil {
		return err
	}
	if samePath(base, s.dir) || pathInside(s.dir, base) {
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
		state.Current, err = s.copyRoot(current.dir, fingerprint(m.caCert.Raw), true)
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

func (s managedStore) importTrust(state *managedAuthority) error {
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
			state.Location[state.Current] = append(state.Location[state.Current], entry.trustLocation)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.trustPath(state.Current)), 0700); err != nil {
		return err
	}
	return writeCAState(s.trustPath(state.Current), receipt)
}

func appendUniqueLocations(list, extra []trustLocation) []trustLocation {
	for _, loc := range extra {
		if !slices.Contains(list, loc) {
			list = append(list, loc)
		}
	}
	return list
}

func (s managedStore) prepareCA(state *managedAuthority, ecdsa bool) error {
	if state.Next != "" || state.Previous != "" {
		return fmt.Errorf("finish or roll back the current CA rotation first")
	}
	ids := state.projectIDs()
	if len(ids) == 0 {
		return fmt.Errorf("register a managed project first")
	}
	for _, id := range ids {
		project, err := s.registeredProject(*state, id)
		if err != nil {
			return fmt.Errorf("project %q: %w", id, err)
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
	return s.save(state)
}

func (s managedStore) activateCA(state *managedAuthority) error {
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
	return s.save(state)
}

func (s managedStore) rollbackCA(state *managedAuthority) error {
	switch {
	case state.Next != "":
		state.Next = ""
	case state.Previous != "":
		for _, id := range state.projectIDs() {
			if d := state.project(id).Deployment; d != nil && d.Issuer != state.Previous {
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
	return s.save(state)
}

func (s managedStore) verifyNextTrust(sha string, required []trustLocation) (*x509.Certificate, error) {
	ca, err := s.certificate(sha, true)
	if err != nil {
		return nil, err
	}
	selection := make(trustSelection)
	for _, loc := range required {
		selection[loc.Store] = true
	}
	for _, result := range inspectRotationLocations(ca, selection, required) {
		if slices.Contains(required, trustLocation{Store: result.Store, Path: result.Path}) && (result.Trusted == nil || !*result.Trusted) {
			return nil, fmt.Errorf("next CA is not trusted in %s %q", result.Store, result.Path)
		}
	}
	return ca, nil
}

func (s managedStore) trustCA(state *managedAuthority, generation, stores string, report *managedReport) error {
	hash := state.Current
	if generation == "next" {
		hash = state.Next
	}
	ca, err := s.certificate(hash, false)
	if err != nil {
		return err
	}
	selection, err := parseTrustStores(stores)
	if err != nil {
		return err
	}
	if len(selection) == 0 {
		return fmt.Errorf("select at least one trust store")
	}
	result, err := changePublicTrustAt(s.trustPath(hash), hash, ca, selection, false, nil)
	report.Trust = &result
	if state.Location == nil {
		state.Location = make(map[string][]trustLocation)
	}
	var verified []trustLocation
	for _, row := range result.Stores {
		if row.Trusted != nil && *row.Trusted {
			verified = append(verified, trustLocation{Store: row.Store, Path: row.Path})
		}
	}
	state.Location[hash] = appendUniqueLocations(state.Location[hash], verified)
	state.Revision++
	if state.Version == 3 {
		state.Epoch++
	}
	return errors.Join(err, s.save(state))
}

func (s managedStore) exportRoots(state managedAuthority, out string, overlap bool) error {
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
	path, err := resolvedPath(out)
	if err != nil {
		return err
	}
	if pathInside(filepath.Dir(s.dir), path) || samePath(filepath.Base(path), rootKeyName) {
		return fmt.Errorf("export output must be outside managed authority directories and must not be a CA key file")
	}
	return writeFiles([]outputFile{{path: path, mode: 0644, data: data}})
}
