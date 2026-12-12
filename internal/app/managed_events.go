package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"filippo.io/mkcert/internal/fileio"
)

type executionResult struct {
	DeploymentStatus string `json:"deployment_status,omitempty"`
	AuditStatus      string `json:"audit_status,omitempty"`
	ExecutionID      string `json:"execution_id,omitempty"`
}

// Each event is a bounded, atomically published JSONL segment. The project
// lock serializes writers, including a retry of the same execution ID.
func (s managedStore) appendRun(id string, run planRun) error {
	if !operationID.MatchString(id) || !operationID.MatchString(run.ID) {
		return fmt.Errorf("invalid audit identifier")
	}
	dir := s.planPath(id) + ".events"
	if err := checkFileDirectory(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(run)
	if err != nil {
		return err
	}
	if len(data)+1 > maxCAStateSize {
		return fmt.Errorf("audit event exceeds %d bytes", maxCAStateSize)
	}
	data = append(data, '\n')
	path := filepath.Join(dir, run.ID+".jsonl")
	previous, err := readBoundedRegularFile(path, maxCAStateSize)
	if err == nil {
		if bytes.Equal(previous, data) {
			return nil
		}
		return fmt.Errorf("conflicting audit execution %s", run.ID)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fileio.WriteFiles([]fileio.Output{{Path: path, Mode: 0600, Data: data}})
}

func (s managedStore) readRuns(id string) ([]planRun, error) {
	var runs []planRun
	err := readCAState(s.planPath(id)+".runs", &runs)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	dir := s.planPath(id) + ".events"
	entries, err := managedMaintenanceDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		key, ok := strings.CutSuffix(entry.Name(), ".jsonl")
		if !ok || !operationID.MatchString(key) {
			return nil, fmt.Errorf("unexpected audit entry %q", entry.Name())
		}
		data, err := readBoundedRegularFile(filepath.Join(dir, entry.Name()), maxCAStateSize)
		if err != nil {
			return nil, err
		}
		var run planRun
		if !bytes.HasSuffix(data, []byte("\n")) || json.Unmarshal(data, &run) != nil || run.ID != key || run.Started.IsZero() {
			return nil, fmt.Errorf("incomplete or invalid audit event %s for plan %s", key, id)
		}
		runs = append(runs, run)
	}
	slices.SortStableFunc(runs, func(a, b planRun) int { return a.Started.Compare(b.Started) })
	return runs, nil
}
