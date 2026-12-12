package fileio

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func ResolvedPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	// CAROOT need not exist yet, but an existing ancestor can be a symlink.
	for parent := path; ; parent = filepath.Dir(parent) {
		resolved, err := filepath.EvalSymlinks(parent)
		if err == nil {
			relative, err := filepath.Rel(parent, path)
			return filepath.Join(resolved, relative), err
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(parent) == parent {
			return "", err
		}
	}
}

func SamePath(a, b string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func ValidateOutput(path string) error {
	_, err := InspectOutput(path)
	return err
}

func InspectOutput(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("inspect output %q: %w", path, err)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("output %q is not a regular file", path)
	}
	return info, nil
}

type Output struct {
	Path    string
	Data    []byte
	Mode    os.FileMode
	Private bool
}

func WriteFiles(outputs []Output) error {
	return WriteFilesWithRollback(outputs, nil)
}

func WritePEMPair(outputs []Output, acquireLock bool) error {
	// Sync both new files before ordinary issuance joins the publication queue.
	// Ensure already holds the directory locks for its reuse decision.
	return withStagedOutputs(outputs, func(staged []string) error {
		if acquireLock {
			unlock, err := LockPEMPair([]string{outputs[0].Path, outputs[1].Path})
			if err != nil {
				return err
			}
			defer unlock()
			if err := ValidateOutput(outputs[1].Path); err != nil {
				return err
			}
		}
		return publishPEMPair(outputs, staged)
	})
}

func publishPEMPair(outputs []Output, staged []string) error {
	certPath := outputs[0].Path
	if err := ValidateOutput(certPath); err != nil {
		return err
	}
	info, err := os.Stat(certPath)
	if errors.Is(err, os.ErrNotExist) {
		return publishOutputs(outputs, staged, func() error { return os.Remove(certPath) })
	}
	if err != nil {
		return fmt.Errorf("inspect certificate before publishing the PEM pair: %w", err)
	}
	original, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("back up certificate before publishing the PEM pair: %w", err)
	}
	backup, err := stageOutput(Output{Path: certPath, Data: original, Mode: 0600})
	if err != nil {
		return err
	}
	keepBackup := false
	defer func() {
		if !keepBackup {
			_ = os.Remove(backup)
		}
	}()
	return publishOutputs(outputs, staged, func() error {
		if err := os.Rename(backup, certPath); err != nil {
			keepBackup = true
			return fmt.Errorf("restore previous certificate from %q: %w", backup, err)
		}
		if err := os.Chmod(certPath, info.Mode().Perm()); err != nil {
			return fmt.Errorf("restore previous certificate permissions: %w", err)
		}
		return nil
	})
}

func WriteFilesWithRollback(outputs []Output, rollback func() error) error {
	return withStagedOutputs(outputs, func(staged []string) error {
		return publishOutputs(outputs, staged, rollback)
	})
}

// Stage every file before replacing any destination.
func withStagedOutputs(outputs []Output, publish func([]string) error) error {
	staged := make([]string, len(outputs))
	defer func() {
		for _, path := range staged {
			if path != "" {
				_ = os.Remove(path)
			}
		}
	}()
	for i, output := range outputs {
		if err := ValidateOutput(output.Path); err != nil {
			return err
		}
		temp, err := stageOutput(output)
		if err != nil {
			return err
		}
		staged[i] = temp
	}
	return publish(staged)
}

func publishOutputs(outputs []Output, staged []string, rollback func() error) error {
	for i, output := range outputs {
		if err := os.Rename(staged[i], output.Path); err != nil {
			err = fmt.Errorf("publish %q after writing %d of %d outputs: %w", output.Path, i, len(outputs), err)
			if i > 0 && rollback != nil {
				if restoreErr := rollback(); restoreErr != nil {
					return errors.Join(err, restoreErr)
				}
			}
			return err
		}
		staged[i] = ""
	}
	return nil
}

func stageOutput(output Output) (string, error) {
	temp, err := os.CreateTemp(filepath.Dir(output.Path), ".mkcert-*")
	if err != nil {
		return "", fmt.Errorf("stage %q: %w", output.Path, err)
	}
	if err := errors.Join(writeOutput(temp, output), temp.Close()); err != nil {
		_ = os.Remove(temp.Name())
		return "", fmt.Errorf("stage %q: %w", output.Path, err)
	}
	return temp.Name(), nil
}

func writeOutput(temp *os.File, output Output) error {
	if output.Private {
		if err := restrictPrivateOutput(temp); err != nil {
			return fmt.Errorf("restrict private output permissions: %w", err)
		}
	}
	if _, err := temp.Write(output.Data); err != nil {
		return err
	}
	if err := temp.Chmod(output.Mode); err != nil {
		return err
	}
	return temp.Sync()
}
func PathInside(dir, path string) bool {
	relative, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(relative)
}

func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
