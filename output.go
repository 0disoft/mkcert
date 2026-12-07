package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var safeFileName = strings.NewReplacer(
	"/", "_", "\\", "_", ":", "_", "*", "_wildcard", "?", "_",
	"\"", "_", "<", "_", ">", "_", "|", "_",
)

func (m *mkcert) outputFiles(hosts []string) ([]string, error) {
	cert, key, p12 := m.fileNames(hosts)
	paths := []string{cert, key}
	switch {
	case m.csrPath != "":
		paths = []string{cert}
	case m.pkcs12:
		paths = []string{p12}
	}

	canonical, err := m.validateOutputPaths(paths)
	if err != nil {
		return nil, err
	}
	if len(canonical) == 2 && samePath(canonical[0], canonical[1]) {
		if runtime.GOOS != "windows" && canonical[0] != canonical[1] {
			return nil, fmt.Errorf("use exactly the same certificate and key path for combined PEM output")
		}
		return canonical[:1], nil
	}
	if m.csrPath != "" {
		request, err := resolvedPath(m.csrPath)
		if err != nil {
			return nil, fmt.Errorf("resolve CSR path: %w", err)
		}
		if samePath(canonical[0], request) {
			return nil, fmt.Errorf("output %q would replace the CSR", paths[0])
		}
	}
	// Single-file publication uses these paths directly. Pair publication
	// revalidates and locks both destinations before writing.
	if len(canonical) == 1 {
		return canonical, nil
	}
	return paths, nil
}

func (m *mkcert) validateOutputPaths(paths []string) ([]string, error) {
	caDir, err := resolvedPath(m.CAROOT)
	if err != nil {
		return nil, fmt.Errorf("resolve CAROOT: %w", err)
	}
	canonical := make([]string, 0, len(paths))
	for _, path := range paths {
		base := filepath.Base(path)
		if strings.EqualFold(base, ensureLockName) {
			return nil, fmt.Errorf("output %q would replace a certificate renewal lock", path)
		}
		if runtime.GOOS == "windows" && (!filepath.IsLocal(base) || strings.TrimRight(base, " .") != base) {
			return nil, fmt.Errorf("invalid Windows output filename %q", path)
		}
		dir, err := resolvedPath(filepath.Dir(path))
		if err != nil {
			return nil, fmt.Errorf("resolve output directory for %q: %w", path, err)
		}
		target := filepath.Join(dir, base)
		for _, name := range []string{rootName, rootKeyName, caLockName} {
			// Reserve these names regardless of the filesystem's case mode.
			if strings.EqualFold(target, filepath.Join(caDir, name)) {
				return nil, fmt.Errorf("output %q would replace a CA file", path)
			}
		}
		info, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("inspect output directory for %q: %w", path, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("output parent for %q is not a directory", path)
		}
		if err := validateOutput(target); err != nil {
			return nil, err
		}
		canonical = append(canonical, target)
	}
	return canonical, nil
}

func resolvedPath(path string) (string, error) {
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

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func validateOutput(path string) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("inspect output %q: %w", path, err)
	case !info.Mode().IsRegular():
		return fmt.Errorf("output %q is not a regular file", path)
	}
	return nil
}

type outputFile struct {
	path string
	data []byte
	mode os.FileMode
}

func writeFiles(outputs []outputFile) error {
	return writeFilesWithRollback(outputs, nil)
}

func writePEMPair(outputs []outputFile) error {
	certPath := outputs[0].path
	if err := validateOutput(certPath); err != nil {
		return err
	}
	info, err := os.Stat(certPath)
	if errors.Is(err, os.ErrNotExist) {
		return writeFilesWithRollback(outputs, func() error { return os.Remove(certPath) })
	}
	if err != nil {
		return fmt.Errorf("inspect certificate before publishing the PEM pair: %w", err)
	}
	restorePermissions, err := captureOutputPermissions(certPath, info.Mode().Perm())
	if err != nil {
		return fmt.Errorf("read previous certificate permissions: %w", err)
	}
	original, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("back up certificate before publishing the PEM pair: %w", err)
	}
	backup, err := stageOutput(outputFile{path: certPath, data: original, mode: 0600})
	if err != nil {
		return err
	}
	keepBackup := false
	defer func() {
		if !keepBackup {
			_ = os.Remove(backup)
		}
	}()
	return writeFilesWithRollback(outputs, func() error {
		if err := os.Rename(backup, certPath); err != nil {
			keepBackup = true
			return fmt.Errorf("restore previous certificate from %q: %w", backup, err)
		}
		if err := restorePermissions(); err != nil {
			return fmt.Errorf("restore previous certificate permissions: %w", err)
		}
		return nil
	})
}

// Stage every file before replacing any destination. PEM pairs also supply a
// way to restore its first file if publication of the second file fails.
func writeFilesWithRollback(outputs []outputFile, rollback func() error) error {
	staged := make([]string, len(outputs))
	defer func() {
		for _, path := range staged {
			if path != "" {
				_ = os.Remove(path)
			}
		}
	}()
	for i, output := range outputs {
		if err := validateOutput(output.path); err != nil {
			return err
		}
		temp, err := stageOutput(output)
		if err != nil {
			return err
		}
		staged[i] = temp
	}
	return publishOutputs(outputs, staged, rollback)
}

func publishOutputs(outputs []outputFile, staged []string, rollback func() error) error {
	for i, output := range outputs {
		if err := os.Rename(staged[i], output.path); err != nil {
			err = fmt.Errorf("publish %q after writing %d of %d outputs: %w", output.path, i, len(outputs), err)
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

func stageOutput(output outputFile) (string, error) {
	temp, err := createStagedFile(filepath.Dir(output.path), output.mode)
	if err != nil {
		return "", fmt.Errorf("stage %q: %w", output.path, err)
	}
	if err := errors.Join(writeOutput(temp, output), temp.Close()); err != nil {
		_ = os.Remove(temp.Name())
		return "", fmt.Errorf("stage %q: %w", output.path, err)
	}
	return temp.Name(), nil
}

func writeOutput(temp *os.File, output outputFile) error {
	if _, err := temp.Write(output.data); err != nil {
		return err
	}
	if err := temp.Chmod(output.mode); err != nil {
		return err
	}
	return temp.Sync()
}
