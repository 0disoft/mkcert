package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

var errProjectNeedsIssuance = errors.New("project certificates need issuance")

type projectConfig struct {
	SchemaVersion int            `json:"schema_version"`
	Entries       []projectEntry `json:"entries"`
}

type projectEntry struct {
	ID        string              `json:"id"`
	Names     []string            `json:"names"`
	Days      int                 `json:"days,omitempty"`
	Client    bool                `json:"client,omitempty"`
	ECDSA     bool                `json:"ecdsa,omitempty"`
	CertFile  string              `json:"cert_file"`
	KeyFile   string              `json:"key_file"`
	Endpoints projectEndpointList `json:"endpoints,omitempty"`
}

type projectEndpoint struct {
	Address    string  `json:"address"`
	ServerName *string `json:"server_name,omitempty"`
}

type projectEndpointList []projectEndpoint

func (list *projectEndpointList) UnmarshalJSON(data []byte) error {
	var endpoints []projectEndpoint
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&endpoints); err != nil {
		return fmt.Errorf("invalid endpoints: %w", err)
	}
	if len(endpoints) == 0 {
		return fmt.Errorf("endpoints must include at least one TLS address")
	}
	*list = endpoints
	return nil
}

type projectPair struct {
	id        string
	spec      issuanceSpec
	output    certificateOutput
	endpoints []projectTLSEndpoint
}

type projectPlan struct {
	version   int
	pairs     []projectPair
	validator outputPathValidator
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
	if config.SchemaVersion != 1 && config.SchemaVersion != 2 {
		return config, fmt.Errorf("unsupported schema_version %d, expected 1 or 2", config.SchemaVersion)
	}
	if len(config.Entries) == 0 {
		return config, fmt.Errorf("entries must include at least one certificate")
	}
	if config.SchemaVersion == 1 {
		for _, entry := range config.Entries {
			if len(entry.Endpoints) != 0 {
				return config, fmt.Errorf("entry %q: endpoints require project schema_version 2", entry.ID)
			}
		}
	}
	return config, nil
}

type projectPath struct {
	path  string
	owner string
	info  os.FileInfo
}

type projectPathIndex struct {
	byPath   map[string]projectPath
	existing []projectPath
}

func projectPathKey(path string) string {
	return strings.Map(func(r rune) rune {
		// Match EqualFold, including Unicode classes whose members do not
		// share a lowercase form, such as the two lowercase Greek sigmas.
		if r > unicode.MaxASCII {
			smallest := r
			for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
				smallest = min(smallest, next)
			}
			r = smallest
		}
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, path)
}

func (paths *projectPathIndex) add(path, owner string, info os.FileInfo) error {
	key := projectPathKey(path)
	if previous, found := paths.byPath[key]; found {
		return fmt.Errorf("output %q conflicts with %s path %q", path, previous.owner, previous.path)
	}
	current := projectPath{path, owner, info}
	if info != nil {
		for _, previous := range paths.existing {
			if os.SameFile(info, previous.info) {
				return fmt.Errorf("output %q conflicts with %s path %q", path, previous.owner, previous.path)
			}
		}
		paths.existing = append(paths.existing, current)
	}
	paths.byPath[key] = current
	return nil
}

func projectOutputPath(dir, path string) (string, error) {
	if !filepath.IsLocal(path) || filepath.Clean(path) == "." {
		return "", fmt.Errorf("output path %q must be a file inside the project directory", path)
	}
	return filepath.Join(dir, path), nil
}

func (m *mkcert) preflightProject() (projectPlan, error) {
	path, err := resolvedPath(m.configFile)
	if err != nil {
		return projectPlan{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return projectPlan{}, err
	}
	if !info.Mode().IsRegular() {
		return projectPlan{}, fmt.Errorf("project configuration %q is not a regular file", path)
	}
	config, err := readProject(path)
	if err != nil {
		return projectPlan{}, err
	}
	dir := filepath.Dir(path)
	validator, err := m.newOutputPathValidator()
	if err != nil {
		return projectPlan{}, err
	}
	validator.parents = make(map[string]string)
	paths := projectPathIndex{byPath: make(map[string]projectPath, 2*len(config.Entries)+1)}
	if err := paths.add(path, "configuration", info); err != nil {
		return projectPlan{}, err
	}
	selected := make(map[string]bool, len(m.projectEntries))
	for _, id := range m.projectEntries {
		if selected[id] {
			return projectPlan{}, fmt.Errorf("duplicate selected entry id %q", id)
		}
		selected[id] = true
	}
	ids := make(map[string]bool, len(config.Entries))
	pairs := make([]projectPair, 0, len(config.Entries))
	for i, entry := range config.Entries {
		if entry.ID == "" || strings.TrimSpace(entry.ID) != entry.ID {
			return projectPlan{}, fmt.Errorf("entry %d must have a nonempty id without surrounding whitespace", i+1)
		}
		if ids[entry.ID] {
			return projectPlan{}, fmt.Errorf("duplicate entry id %q", entry.ID)
		}
		ids[entry.ID] = true
		pair, err := prepareProjectPair(entry, dir, &validator, &paths)
		if err != nil {
			return projectPlan{}, fmt.Errorf("entry %q: %w", entry.ID, err)
		}
		if len(selected) == 0 || selected[entry.ID] {
			pairs = append(pairs, pair)
		}
	}
	for _, id := range m.projectEntries {
		if !ids[id] {
			return projectPlan{}, fmt.Errorf("unknown project entry id %q", id)
		}
	}
	// Keep the resolved CA scope, but refresh directory observations before
	// consuming any output. Apply also revalidates under its output locks.
	clear(validator.parents)
	return projectPlan{version: config.SchemaVersion, pairs: pairs, validator: validator}, nil
}

func prepareProjectPair(entry projectEntry, dir string, validator *outputPathValidator, paths *projectPathIndex) (projectPair, error) {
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
	tpl, _, err := leafTemplate(entry.Names, entry.Client)
	if err != nil {
		return projectPair{}, err
	}
	endpoints, err := prepareProjectTLSEndpoints(entry.Endpoints)
	if err != nil {
		return projectPair{}, err
	}
	out := certificateOutput{format: formatPEMPair, file: certFile, keyFile: keyFile}
	owner := fmt.Sprintf("entry %q", entry.ID)
	for _, outputPath := range []*string{&out.file, &out.keyFile} {
		path, info, err := validator.inspect(*outputPath)
		if err != nil {
			return projectPair{}, err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil || !filepath.IsLocal(rel) {
			return projectPair{}, fmt.Errorf("resolved output %q is outside the project directory", path)
		}
		if err := paths.add(path, owner, info); err != nil {
			return projectPair{}, err
		}
		*outputPath = path
	}
	spec := issuanceSpec{template: *tpl, days: entry.Days, ecdsa: entry.ECDSA}
	return projectPair{id: entry.ID, spec: spec, output: out, endpoints: endpoints}, nil
}

func (m *mkcert) runProject(action commandAction, selection trustSelection, stdout io.Writer) error {
	plan, err := m.preflightProject()
	if err != nil {
		return fmt.Errorf("validate project configuration: %w", err)
	}
	session := issuanceSession{root: m, selection: selection, project: true}
	report := projectResult{SchemaVersion: 1, Mode: "apply", Entries: make([]issuanceResult, 0, len(plan.pairs))}
	readOnly := action != commandProjectApply
	switch action {
	case commandProjectPlan:
		report.Mode = "plan"
	case commandProjectCheck:
		report.Mode = "check"
	}
	var failures []error
	needsIssuance := false
	for _, pair := range plan.pairs {
		var decision pairDecision
		var err error
		if readOnly {
			var paths []string
			paths, err = inspectPairPaths(&plan.validator, pair.output, true)
			if err == nil {
				decision, err = session.planPairAt(pair.spec, paths)
			}
		} else {
			decision, err = session.ensurePair(pair.spec, pair.output)
		}
		result := reportPair(pair.output, decision, err)
		result.ID = pair.id
		report.Entries = append(report.Entries, result)
		if err != nil {
			failures = append(failures, fmt.Errorf("entry %q: %w", pair.id, err))
		}
		needsIssuance = needsIssuance || result.Action == "create" || result.Action == "renew"
	}
	if m.jsonOutput {
		failures = append(failures, writeIssuanceJSON(stdout, report))
	} else {
		for _, result := range report.Entries {
			if err := writeIssuanceResult(stdout, result); err != nil {
				failures = append(failures, err)
				break
			}
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if action == commandProjectCheck && needsIssuance {
		return errProjectNeedsIssuance
	}
	return nil
}
