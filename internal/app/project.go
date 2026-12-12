package app

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/truststore"
)

var errProjectNeedsIssuance = errors.New("project certificates need issuance")

const maxLegacyProjectSize = 16 << 20

type projectConfig struct {
	SchemaVersion int            `json:"schema_version"`
	Entries       []projectEntry `json:"entries"`
	ComposeFile   *string        `json:"compose_file,omitempty"`
	NodeProbes    []nodeProbe    `json:"node_probes,omitempty"`
}

type projectEntry struct {
	ID             string              `json:"id"`
	Names          []string            `json:"names"`
	Days           int                 `json:"days,omitempty"`
	Client         bool                `json:"client,omitempty"`
	ECDSA          bool                `json:"ecdsa,omitempty"`
	CertFile       string              `json:"cert_file"`
	KeyFile        string              `json:"key_file"`
	Endpoints      projectEndpointList `json:"endpoints,omitempty"`
	ComposeService *string             `json:"compose_service,omitempty"`
}

type projectEndpoint struct {
	Address     string  `json:"address"`
	ServerName  *string `json:"server_name,omitempty"`
	ClientEntry *string `json:"client_entry,omitempty"`
	HealthPath  *string `json:"health_path,omitempty"`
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
	id             string
	spec           issuanceSpec
	output         certificateOutput
	endpoints      []projectTLSEndpoint
	composeService string
}

type projectPlan struct {
	version     int
	pairs       []projectPair
	dir         string
	clients     map[string]certificateOutput
	composeFile string
	nodeProbes  []nodeProbe
}

type projectPathPolicy struct {
	scope      outputPathScope
	publicOnly bool
}

func (p projectPathPolicy) validator() outputPathValidator {
	// Directory observations belong to one phase or worker.
	return outputPathValidator{outputPathScope: p.scope, parents: make(map[string]string)}
}

type projectResult struct {
	SchemaVersion int              `json:"schema_version"`
	Mode          string           `json:"mode"`
	Entries       []issuanceResult `json:"entries"`
}

func readProject(path string) (projectConfig, error) {
	var config projectConfig
	if err := readStrictJSONFile(path, maxLegacyProjectSize, &config); err != nil {
		return config, err
	}
	if config.SchemaVersion < 1 || config.SchemaVersion > 5 {
		return config, fmt.Errorf("unsupported schema_version %d, expected 1 through 5", config.SchemaVersion)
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
	if config.SchemaVersion == 2 {
		for _, entry := range config.Entries {
			for _, endpoint := range entry.Endpoints {
				if endpoint.ClientEntry != nil || endpoint.HealthPath != nil {
					return config, fmt.Errorf("entry %q: client_entry and health_path require project schema_version 3", entry.ID)
				}
			}
		}
	}
	if config.SchemaVersion < 4 {
		if config.ComposeFile != nil {
			return config, fmt.Errorf("compose_file requires project schema_version 4")
		}
		for _, entry := range config.Entries {
			if entry.ComposeService != nil {
				return config, fmt.Errorf("entry %q: compose_service requires project schema_version 4", entry.ID)
			}
		}
	}
	if config.SchemaVersion < 5 && config.NodeProbes != nil {
		return config, fmt.Errorf("node_probes requires project schema_version 5")
	}
	return config, nil
}

type projectPath struct {
	path  string
	owner string
	info  os.FileInfo
}

type projectPathIndex struct {
	byPath    map[string]projectPath
	byFile    map[projectFileID]projectPath
	existing  []projectPath
	unindexed []projectPath
}

type projectFileID struct{ device, inode uint64 }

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
		candidates := paths.existing
		id, indexed := identifyProjectFile(info)
		if indexed {
			if previous, found := paths.byFile[id]; found {
				return fmt.Errorf("output %q conflicts with %s path %q", path, previous.owner, previous.path)
			}
			candidates = paths.unindexed
		}
		for _, previous := range candidates {
			if os.SameFile(info, previous.info) {
				return fmt.Errorf("output %q conflicts with %s path %q", path, previous.owner, previous.path)
			}
		}
		if indexed {
			if paths.byFile == nil {
				paths.byFile = make(map[projectFileID]projectPath)
			}
			paths.byFile[id] = current
		} else {
			paths.unindexed = append(paths.unindexed, current)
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

func (m *mkcert) preflightProject(publicOnly bool) (projectPlan, projectPathPolicy, error) {
	path, err := fileio.ResolvedPath(m.configFile)
	if err != nil {
		return projectPlan{}, projectPathPolicy{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return projectPlan{}, projectPathPolicy{}, err
	}
	if !info.Mode().IsRegular() {
		return projectPlan{}, projectPathPolicy{}, fmt.Errorf("project configuration %q is not a regular file", path)
	}
	config, err := readProject(path)
	if err != nil {
		return projectPlan{}, projectPathPolicy{}, err
	}
	policy := projectPathPolicy{publicOnly: publicOnly}
	if !publicOnly {
		policy.scope, err = m.outputPathScope()
		if err != nil {
			return projectPlan{}, projectPathPolicy{}, err
		}
	}
	plan, err := buildProjectPlan(config, path, info, m.projectEntries, policy)
	return plan, policy, err
}

func buildProjectPlan(config projectConfig, path string, info os.FileInfo, entries []string, policy projectPathPolicy) (projectPlan, error) {
	dir := filepath.Dir(path)
	validator := policy.validator()
	paths := projectPathIndex{byPath: make(map[string]projectPath, 2*len(config.Entries)+1)}
	if err := paths.add(path, "configuration", info); err != nil {
		return projectPlan{}, err
	}
	var composeFile string
	if config.ComposeFile != nil {
		candidate, err := projectOutputPath(dir, *config.ComposeFile)
		if err != nil {
			return projectPlan{}, fmt.Errorf("compose_file: %w", err)
		}
		composeFile, err = fileio.ResolvedPath(candidate)
		if err != nil {
			return projectPlan{}, fmt.Errorf("resolve compose_file: %w", err)
		}
		if rel, err := filepath.Rel(dir, composeFile); err != nil || !filepath.IsLocal(rel) {
			return projectPlan{}, fmt.Errorf("compose_file must be inside the project directory")
		}
		// Public-only verification may have a project manifest and leaves
		// without the original Compose file.
		var composeInfo os.FileInfo
		if !policy.publicOnly {
			composeInfo, err = fileio.InspectOutput(composeFile)
			if err != nil {
				return projectPlan{}, err
			}
		}
		if err := paths.add(composeFile, "Compose configuration", composeInfo); err != nil {
			return projectPlan{}, err
		}
	}
	selected := make(map[string]bool, len(entries))
	for _, id := range entries {
		if selected[id] {
			return projectPlan{}, fmt.Errorf("duplicate selected entry id %q", id)
		}
		selected[id] = true
	}
	ids := make(map[string]bool, len(config.Entries))
	pairs := make([]projectPair, 0, len(config.Entries))
	var clients map[string]certificateOutput
	if config.SchemaVersion >= 3 {
		clients = make(map[string]certificateOutput)
	}
	for i, entry := range config.Entries {
		if entry.ID == "" || strings.TrimSpace(entry.ID) != entry.ID {
			return projectPlan{}, fmt.Errorf("entry %d must have a nonempty id without surrounding whitespace", i+1)
		}
		if ids[entry.ID] {
			return projectPlan{}, fmt.Errorf("duplicate entry id %q", entry.ID)
		}
		ids[entry.ID] = true
		included := len(selected) == 0 || selected[entry.ID]
		pair, err := prepareProjectPair(entry, dir, &validator, &paths, policy.publicOnly, included)
		if err != nil {
			return projectPlan{}, fmt.Errorf("entry %q: %w", entry.ID, err)
		}
		if included {
			pairs = append(pairs, pair)
		}
		if clients != nil && entry.Client {
			clients[entry.ID] = pair.output
		}
	}
	for _, id := range entries {
		if !ids[id] {
			return projectPlan{}, fmt.Errorf("unknown project entry id %q", id)
		}
	}
	if clients != nil {
		for _, entry := range config.Entries {
			for _, endpoint := range entry.Endpoints {
				if endpoint.ClientEntry != nil {
					if _, ok := clients[*endpoint.ClientEntry]; !ok {
						return projectPlan{}, fmt.Errorf("entry %q: client_entry %q must reference an entry with client: true", entry.ID, *endpoint.ClientEntry)
					}
				}
			}
		}
	}
	probes, err := prepareNodeProbes(config.NodeProbes, config.Entries, composeFile)
	if err != nil {
		return projectPlan{}, err
	}
	return projectPlan{version: config.SchemaVersion, pairs: pairs, dir: dir, clients: clients, composeFile: composeFile, nodeProbes: probes}, nil
}

func inspectProjectFile(validator *outputPathValidator, dir, path string) (string, os.FileInfo, error) {
	resolved, info, err := validator.inspect(path)
	if err != nil {
		return "", nil, err
	}
	if rel, err := filepath.Rel(dir, resolved); err != nil || !filepath.IsLocal(rel) {
		return "", nil, fmt.Errorf("resolved output %q is outside the project directory", resolved)
	}
	return resolved, info, nil
}

func (entry projectEntry) certificateSpec() managed.Certificate {
	return managed.Certificate{ID: entry.ID, Names: entry.Names, Days: entry.Days, Client: entry.Client, ECDSA: entry.ECDSA}
}

func validateCertificateSpec(spec managed.Certificate) error {
	if len(spec.Names) == 0 {
		return fmt.Errorf("names must include at least one certificate name")
	}
	if spec.Days < 0 || spec.Days > certificate.MaxLeafDays {
		return fmt.Errorf("days must be between 0 and %d (0 uses the default)", certificate.MaxLeafDays)
	}
	return nil
}

func projectTemplate(spec managed.Certificate) (*x509.Certificate, error) {
	if err := validateCertificateSpec(spec); err != nil {
		return nil, err
	}
	tpl, _, err := leafTemplate(spec.Names, spec.Client)
	return tpl, err
}

func checkEndpoint(check managed.Check) projectEndpoint {
	return projectEndpoint{Address: check.Address, ServerName: check.ServerName, ClientEntry: check.ClientCertificate, HealthPath: check.HealthPath}
}

func prepareProjectPair(entry projectEntry, dir string, validator *outputPathValidator, paths *projectPathIndex, publicOnly, included bool) (projectPair, error) {
	cert := entry.certificateSpec()
	tpl, err := projectTemplate(cert)
	if err != nil {
		return projectPair{}, err
	}
	certFile, err := projectOutputPath(dir, entry.CertFile)
	if err != nil {
		return projectPair{}, err
	}
	keyFile, err := projectOutputPath(dir, entry.KeyFile)
	if err != nil {
		return projectPair{}, err
	}
	endpoints, err := prepareProjectTLSEndpoints(entry.Endpoints)
	if err != nil {
		return projectPair{}, err
	}
	out := certificateOutput{format: formatPEMPair, file: certFile, keyFile: keyFile}
	owner := fmt.Sprintf("entry %q", entry.ID)
	outputs := []*string{&out.file, &out.keyFile}
	inspected := len(outputs)
	if publicOnly {
		// Validate all configured paths lexically. Only the selected public
		// leaves are required on disk in a separate verification environment.
		inspected = 0
		if included {
			inspected = 1
		}
	}
	for _, outputPath := range outputs[:inspected] {
		path, info, err := inspectProjectFile(validator, dir, *outputPath)
		if err != nil {
			return projectPair{}, err
		}
		if err := paths.add(path, owner, info); err != nil {
			return projectPair{}, err
		}
		*outputPath = path
	}
	for _, outputPath := range outputs[inspected:] {
		if err := paths.add(*outputPath, owner, nil); err != nil {
			return projectPair{}, err
		}
	}
	spec := issuanceSpec{template: *tpl, days: cert.Days, ecdsa: cert.ECDSA}
	pair := projectPair{id: entry.ID, spec: spec, output: out, endpoints: endpoints}
	if entry.ComposeService != nil {
		if !composeServiceName.MatchString(*entry.ComposeService) {
			return projectPair{}, fmt.Errorf("invalid compose_service %q", *entry.ComposeService)
		}
		pair.composeService = *entry.ComposeService
	}
	return pair, nil
}

func (m *mkcert) runProject(action commandAction, selection truststore.Selection, stdout io.Writer) error {
	plan, policy, err := m.preflightProject(false)
	if err != nil {
		return fmt.Errorf("validate project configuration: %w", err)
	}
	session := issuanceSession{root: m, selection: selection, project: true}
	report := projectResult{SchemaVersion: 1, Mode: "apply"}
	readOnly := action != commandProjectApply
	switch action {
	case commandProjectPlan:
		report.Mode = "plan"
	case commandProjectCheck:
		report.Mode = "check"
	}
	report.Entries, err = plan.issuanceResults(&session, policy, readOnly)
	if m.jsonOutput {
		err = errors.Join(err, writeIssuanceJSON(stdout, report))
	} else {
		for _, result := range report.Entries {
			if writeErr := writeIssuanceResult(stdout, result); writeErr != nil {
				err = errors.Join(err, writeErr)
				break
			}
		}
	}
	if err != nil {
		return err
	}
	if action == commandProjectCheck && slices.ContainsFunc(report.Entries, requiresIssuance) {
		return errProjectNeedsIssuance
	}
	return nil
}

func requiresIssuance(result issuanceResult) bool {
	return result.Action == "create" || result.Action == "renew"
}

func (plan projectPlan) issuanceResults(session *issuanceSession, policy projectPathPolicy, readOnly bool) ([]issuanceResult, error) {
	results := make([]issuanceResult, len(plan.pairs))
	failures := make([]error, len(plan.pairs))
	inspect := func(i int, validator *outputPathValidator, session *issuanceSession) {
		pair := plan.pairs[i]
		var decision pairDecision
		var err error
		if readOnly {
			var paths []string
			paths, err = inspectPairPaths(validator, pair.output, true)
			if err == nil {
				decision, err = session.planPairAt(pair.spec, paths)
			}
		} else {
			decision, err = session.ensurePair(pair.spec, pair.output)
		}
		result := reportPair(pair.output, decision, err)
		result.ID = pair.id
		results[i] = result
		if err != nil {
			failures[i] = fmt.Errorf("entry %q: %w", pair.id, err)
		}
	}
	const minParallelPairs = 64
	workers := min(4, runtime.GOMAXPROCS(0))
	if !readOnly || len(plan.pairs) < minParallelPairs || workers < 2 {
		validator := policy.validator()
		for i := range plan.pairs {
			inspect(i, &validator, session)
		}
	} else {
		// Resolve the issuer before starting workers. The root pool is shared
		// read-only and each worker has its own output directory cache.
		if ca, _ := session.publicCA(false); ca != nil {
			session.verificationRoots()
		}
		var group sync.WaitGroup
		for worker := range workers {
			group.Go(func() {
				validator := policy.validator()
				local := *session
				for i := worker; i < len(plan.pairs); i += workers {
					inspect(i, &validator, &local)
				}
			})
		}
		group.Wait()
	}
	return results, errors.Join(failures...)
}
