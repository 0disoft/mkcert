package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
)

type deploymentChange struct {
	ID       string    `json:"id"`
	Previous [2]string `json:"previous_sha256"`
	Next     [2]string `json:"next_sha256"`
}

type deploymentJournal struct {
	Version         int                `json:"schema_version"`
	Scope           string             `json:"scope_sha256"`
	ComposeRevision string             `json:"compose_sha256"`
	CA              []byte             `json:"public_ca_der"`
	PreviousCA      []byte             `json:"previous_public_ca_der,omitempty"`
	Changes         []deploymentChange `json:"changes"`
	Complete        bool               `json:"complete"`
}

type deploymentFile struct {
	Data []byte      `json:"pem"`
	Mode os.FileMode `json:"mode"`
}

type deploymentBackup [2]deploymentFile

type deploymentState struct {
	dir string
}

func deploymentStateFor(base string, plan projectPlan) (deploymentState, error) {
	base, err := fileio.ResolvedPath(base)
	if err != nil {
		return deploymentState{}, err
	}
	info, err := os.Stat(base)
	if err != nil || !info.IsDir() {
		return deploymentState{}, fmt.Errorf("local CAROOT must exist before Compose deployment; issue the project's initial certificates first")
	}
	root := filepath.Join(base, ".mkcert-deploy")
	dir := filepath.Join(root, certificate.Fingerprint([]byte(projectPathKey(plan.composeFile))))
	for _, pair := range plan.pairs {
		for _, path := range pair.output.paths() {
			if fileio.PathInside(root, path) {
				return deploymentState{}, fmt.Errorf("entry %q overlaps the deployment state directory", pair.id)
			}
		}
	}
	for _, path := range []string{root, dir} {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return deploymentState{}, err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return deploymentState{}, err
		}
		if !info.IsDir() {
			return deploymentState{}, fmt.Errorf("deployment state path %q is not a directory", path)
		}
	}
	return deploymentState{dir: dir}, nil
}

func (s deploymentState) journalPath() string { return filepath.Join(s.dir, "journal.json") }
func (s deploymentState) backupPath() string  { return filepath.Join(s.dir, "previous-pem.json") }

func (s deploymentState) readJournal() (*deploymentJournal, error) {
	var journal deploymentJournal
	if err := readCAState(s.journalPath(), &journal); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read deployment journal: %w", err)
	}
	if journal.Version != 1 || journal.Scope == "" || len(journal.Changes) == 0 {
		return nil, fmt.Errorf("invalid deployment journal in %q", s.dir)
	}
	return &journal, nil
}

func (s deploymentState) begin(journal deploymentJournal, backups map[string]deploymentBackup) error {
	if err := writeCAState(s.backupPath(), backups); err != nil {
		return fmt.Errorf("save previous PEM pairs: %w", err)
	}
	if err := writeCAState(s.journalPath(), journal); err != nil {
		return errors.Join(fmt.Errorf("save deployment journal: %w", err), s.clear())
	}
	return nil
}

func (s deploymentState) finish(journal deploymentJournal) error {
	journal.Complete = true
	if err := writeCAState(s.journalPath(), journal); err != nil {
		return fmt.Errorf("mark deployment complete: %w", err)
	}
	return s.clear()
}

func (s deploymentState) clear() error {
	// A completed journal can finish cleanup again after interruption.
	for _, path := range []string{s.backupPath(), s.journalPath()} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear deployment state: %w", err)
		}
	}
	return nil
}

func readDeploymentPair(policy projectPathPolicy, pair projectPair) (deploymentBackup, error) {
	var current deploymentBackup
	validator := policy.validator()
	paths, err := inspectPairPaths(&validator, pair.output, true)
	if err != nil {
		return current, fmt.Errorf("entry %q: %w", pair.id, err)
	}
	for i, path := range paths {
		data, err := readDeploymentFile(path)
		if err != nil {
			return current, fmt.Errorf("entry %q: %w", pair.id, err)
		}
		current[i] = data
	}
	return current, nil
}

func readDeploymentFile(path string) (deploymentFile, error) {
	file, err := openRegular(path)
	if err != nil {
		return deploymentFile{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return deploymentFile{}, err
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return deploymentFile{}, fmt.Errorf("read %q: %w", path, err)
	}
	if len(data) > limit {
		return deploymentFile{}, fmt.Errorf("PEM file %q exceeds %d bytes", path, limit)
	}
	return deploymentFile{Data: data, Mode: info.Mode().Perm()}, nil
}

func (j *deploymentJournal) targets(plan projectPlan) ([]projectPair, []string, error) {
	scope, err := deploymentScope(plan)
	if err != nil {
		return nil, nil, err
	}
	if j.Scope != scope {
		return nil, nil, fmt.Errorf("deployment configuration changed; recover with the original project file")
	}
	pairs := make(map[string]projectPair, len(plan.pairs))
	for _, pair := range plan.pairs {
		pairs[pair.id] = pair
	}
	var changed []projectPair
	var services []string
	for _, change := range j.Changes {
		pair, ok := pairs[change.ID]
		if !ok {
			return nil, nil, fmt.Errorf("unexpected entry %q in deployment journal", change.ID)
		}
		delete(pairs, change.ID)
		changed = append(changed, pair)
		if !slices.Contains(services, pair.composeService) {
			services = append(services, pair.composeService)
		}
	}
	return changed, services, nil
}

func (m *mkcert) recoverDeployment(ctx context.Context, plan projectPlan, policy projectPathPolicy, run composeCommand, state deploymentState, journal *deploymentJournal, report *deploymentReport) error {
	_, services, err := journal.targets(plan)
	if err != nil {
		return err
	}
	report.Services = services
	report.Rollback, err = m.restoreDeployment(ctx, plan, policy, run, state, journal)
	if err == nil {
		report.Status = "rolled_back"
	}
	return err
}

func (m *mkcert) restoreDeployment(ctx context.Context, plan projectPlan, policy projectPathPolicy, run composeCommand, state deploymentState, journal *deploymentJournal) (*projectTLSReport, error) {
	changed, services, err := journal.targets(plan)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(journal.CA)
	if err != nil {
		return nil, fmt.Errorf("read original public CA from deployment journal: %w", err)
	}
	var previous *x509.Certificate
	if len(journal.PreviousCA) != 0 {
		previous, err = x509.ParseCertificate(journal.PreviousCA)
		if err != nil {
			return nil, fmt.Errorf("read overlap CA from deployment journal: %w", err)
		}
	}
	var backups map[string]deploymentBackup
	if err := readCAState(state.backupPath(), &backups); err != nil {
		return nil, fmt.Errorf("read previous PEM pairs: %w", err)
	}
	var restore [][]fileio.Output
	pins := make(map[string]string, len(changed))
	for i, pair := range changed {
		current, err := readDeploymentPair(policy, pair)
		if err != nil {
			return nil, err
		}
		change := journal.Changes[i]
		backup := backups[pair.id]
		var differs bool
		var files []fileio.Output
		for n, path := range pair.output.paths() {
			before, now := certificate.Fingerprint(backup[n].Data), certificate.Fingerprint(current[n].Data)
			if before != change.Previous[n] {
				return nil, fmt.Errorf("backup digest mismatch for %q", path)
			}
			if (now != before && now != change.Next[n]) || current[n].Mode != backup[n].Mode {
				return nil, fmt.Errorf("output %q changed outside the interrupted deployment", path)
			}
			differs = differs || now != before
			files = append(files, fileio.Output{Path: path, Data: backup[n].Data, Mode: backup[n].Mode})
		}
		if err := addDeploymentLeafPin(pins, pair.id, backup[0].Data); err != nil {
			return nil, err
		}
		if differs {
			restore = append(restore, files)
		}
	}
	for _, files := range restore {
		if err := fileio.WritePEMPair(files, false); err != nil {
			return nil, err
		}
	}
	affected := deploymentAffectedPlan(plan, services)
	compose, err := prepareProjectCompose(ctx, affected, run)
	if err != nil {
		return nil, err
	}
	if compose.revision != journal.ComposeRevision {
		return nil, fmt.Errorf("resolved Compose configuration changed; restore it before restarting services")
	}
	if err := compose.restart(ctx, services); err != nil {
		return nil, err
	}
	report, err := m.verifyDeployment(ctx, affected, policy, ca, pins, true, previous)
	if err != nil {
		return report, err
	}
	return report, state.finish(*journal)
}
