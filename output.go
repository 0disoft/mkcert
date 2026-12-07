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

	caDir, err := resolvedPath(m.CAROOT)
	if err != nil {
		return nil, fmt.Errorf("resolve CAROOT: %w", err)
	}
	canonical := make([]string, 0, len(paths))
	for _, path := range paths {
		base := filepath.Base(path)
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
	if len(canonical) == 2 {
		if samePath(canonical[0], canonical[1]) {
			if runtime.GOOS != "windows" && canonical[0] != canonical[1] {
				return nil, fmt.Errorf("use exactly the same certificate and key path for combined PEM output")
			}
			return paths[:1], nil
		}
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
	return paths, nil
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

// Stage every file before replacing any destination. A rename failure can
// still leave a partial publication, so report the failed destination.
func writeFiles(outputs []outputFile) error {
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
		temp, err := os.CreateTemp(filepath.Dir(output.path), ".mkcert-*")
		if err != nil {
			return fmt.Errorf("stage %q: %w", output.path, err)
		}
		staged[i] = temp.Name()
		writeErr := writeOutput(temp, output)
		closeErr := temp.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			return fmt.Errorf("stage %q: %w", output.path, err)
		}
	}
	for i, output := range outputs {
		if err := os.Rename(staged[i], output.path); err != nil {
			return fmt.Errorf("publish %q after writing %d of %d outputs: %w", output.path, i, len(outputs), err)
		}
		staged[i] = ""
	}
	return nil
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
