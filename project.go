package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type projectConfig struct {
	SchemaVersion int            `json:"schema_version"`
	Entries       []projectEntry `json:"entries"`
}

type projectEntry struct {
	ID       string   `json:"id"`
	Names    []string `json:"names"`
	Days     int      `json:"days,omitempty"`
	Client   bool     `json:"client,omitempty"`
	ECDSA    bool     `json:"ecdsa,omitempty"`
	CertFile string   `json:"cert_file"`
	KeyFile  string   `json:"key_file"`
}

type projectPair struct {
	id     string
	m      *mkcert
	tpl    *x509.Certificate
	output certificateOutput
}

type projectResult struct {
	SchemaVersion int              `json:"schema_version"`
	Mode          string           `json:"mode"`
	Entries       []issuanceResult `json:"entries"`
}

func readProject(path string) (projectConfig, error) {
	var config projectConfig
	file, err := os.Open(path)
	if err != nil {
		return config, err
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&config); err != nil {
		return config, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return config, fmt.Errorf("expected one JSON object")
	}
	if config.SchemaVersion != 1 {
		return config, fmt.Errorf("unsupported schema_version %d, expected 1", config.SchemaVersion)
	}
	if len(config.Entries) == 0 {
		return config, fmt.Errorf("entries must include at least one certificate")
	}
	return config, nil
}

type projectPath struct {
	path  string
	owner string
	info  os.FileInfo
}

func registerProjectPath(paths *[]projectPath, path, owner string) error {
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, p := range *paths {
		// Project settings can be shared across operating systems and filesystems.
		if strings.EqualFold(p.path, path) || (info != nil && p.info != nil && os.SameFile(info, p.info)) {
			return fmt.Errorf("output %q conflicts with %s path %q", path, p.owner, p.path)
		}
	}
	*paths = append(*paths, projectPath{path, owner, info})
	return nil
}

func projectOutputPath(dir, path string) (string, error) {
	if !filepath.IsLocal(path) || filepath.Clean(path) == "." {
		return "", fmt.Errorf("output path %q must be a file inside the project directory", path)
	}
	return filepath.Join(dir, path), nil
}

func (m *mkcert) preflightProject() ([]projectPair, error) {
	path, err := resolvedPath(m.configFile)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("project configuration %q is not a regular file", path)
	}
	config, err := readProject(path)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	paths := []projectPath{{path, "configuration", info}}
	ids := make(map[string]bool, len(config.Entries))
	pairs := make([]projectPair, 0, len(config.Entries))
	for i, entry := range config.Entries {
		if entry.ID == "" || strings.TrimSpace(entry.ID) != entry.ID {
			return nil, fmt.Errorf("entry %d must have a nonempty id without surrounding whitespace", i+1)
		}
		if ids[entry.ID] {
			return nil, fmt.Errorf("duplicate entry id %q", entry.ID)
		}
		ids[entry.ID] = true
		pair, err := m.prepareProjectPair(entry, dir, &paths)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", entry.ID, err)
		}
		pairs = append(pairs, pair)
	}
	return pairs, nil
}

func (root *mkcert) prepareProjectPair(entry projectEntry, dir string, paths *[]projectPath) (projectPair, error) {
	if len(entry.Names) == 0 {
		return projectPair{}, fmt.Errorf("names must include at least one certificate name")
	}
	if entry.Days < 0 || entry.Days > maxLeafDays {
		return projectPair{}, fmt.Errorf("days must be between 0 and %d (0 uses the default)", maxLeafDays)
	}
	certFile, err := projectOutputPath(dir, entry.CertFile)
	if err != nil {
		return projectPair{}, err
	}
	keyFile, err := projectOutputPath(dir, entry.KeyFile)
	if err != nil {
		return projectPair{}, err
	}
	m := &mkcert{CAROOT: root.CAROOT, rotationDirs: root.rotationDirs, ensureMode: true,
		ecdsa: entry.ECDSA, client: entry.Client, days: entry.Days}
	tpl, _, err := m.leafTemplate(entry.Names)
	if err != nil {
		return projectPair{}, err
	}
	out := certificateOutput{format: formatPEMPair, file: certFile, keyFile: keyFile}
	canonical, err := m.validateOutputPaths(out.paths())
	if err != nil {
		return projectPair{}, err
	}
	for _, path := range canonical {
		rel, err := filepath.Rel(dir, path)
		if err != nil || !filepath.IsLocal(rel) {
			return projectPair{}, fmt.Errorf("resolved output %q is outside the project directory", path)
		}
		if err := registerProjectPath(paths, path, fmt.Sprintf("entry %q", entry.ID)); err != nil {
			return projectPair{}, err
		}
	}
	out.file, out.keyFile = canonical[0], canonical[1]
	return projectPair{entry.ID, m, tpl, out}, nil
}

func (m *mkcert) runProject(selection trustSelection, stdout io.Writer) error {
	pairs, err := m.preflightProject()
	if err != nil {
		return fmt.Errorf("validate project configuration: %w", err)
	}
	session := issuanceSession{root: m, selection: selection, project: true}
	report := projectResult{SchemaVersion: 1, Mode: "apply", Entries: make([]issuanceResult, 0, len(pairs))}
	if m.planMode {
		report.Mode = "plan"
	}
	var failures []error
	for _, pair := range pairs {
		var decision pairDecision
		var err error
		if m.planMode {
			decision, err = pair.m.planPair(pair.tpl, pair.output, &session)
		} else {
			decision, err = pair.m.ensurePair(pair.tpl, pair.output, &session)
		}
		result := reportPair(pair.output, decision, err)
		result.ID = pair.id
		report.Entries = append(report.Entries, result)
		if err != nil {
			failures = append(failures, fmt.Errorf("entry %q: %w", pair.id, err))
		}
	}
	if m.jsonOutput {
		return errors.Join(errors.Join(failures...), writeIssuanceJSON(stdout, report))
	}
	for _, result := range report.Entries {
		if err := writeIssuanceResult(stdout, result); err != nil {
			failures = append(failures, err)
			break
		}
	}
	return errors.Join(failures...)
}
