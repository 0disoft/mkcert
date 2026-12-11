package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

var safeFileName = strings.NewReplacer(
	"/", "_", "\\", "_", ":", "_", "*", "_wildcard", "?", "_",
	"\"", "_", "<", "_", ">", "_", "|", "_",
)

type certificateFormat uint8

const (
	formatPEMPair certificateFormat = iota + 1
	formatCombinedPEM
	formatCertificatePEM
	formatPKCS12
)

type certificateOutput struct {
	format  certificateFormat
	file    string
	keyFile string
}

func (out certificateOutput) paths() []string {
	if out.format == formatPEMPair {
		return []string{out.file, out.keyFile}
	}
	return []string{out.file}
}

func (m *mkcert) planCertificateOutput(hosts []string) (certificateOutput, error) {
	defaultName := "./" + safeFileName.Replace(hosts[0])
	if len(hosts) > 1 {
		defaultName += "+" + strconv.Itoa(len(hosts)-1)
	}
	if m.client {
		defaultName += "-client"
	}

	certFile := cmp.Or(m.certFile, defaultName+".pem")
	var out certificateOutput
	switch {
	case m.csrPath != "":
		out = certificateOutput{format: formatCertificatePEM, file: certFile}
	case m.pkcs12:
		out = certificateOutput{format: formatPKCS12, file: cmp.Or(m.p12File, defaultName+".p12")}
	default:
		out = certificateOutput{format: formatPEMPair, file: certFile, keyFile: cmp.Or(m.keyFile, defaultName+"-key.pem")}
	}

	canonical, err := m.validateOutputPaths(out.paths())
	if err != nil {
		return certificateOutput{}, err
	}
	if out.format == formatPEMPair && samePath(canonical[0], canonical[1]) {
		if runtime.GOOS != "windows" && canonical[0] != canonical[1] {
			return certificateOutput{}, fmt.Errorf("use exactly the same certificate and key path for combined PEM output")
		}
		return certificateOutput{format: formatCombinedPEM, file: canonical[0]}, nil
	}
	if out.format == formatCertificatePEM {
		request, err := resolvedPath(m.csrPath)
		if err != nil {
			return certificateOutput{}, fmt.Errorf("resolve CSR path: %w", err)
		}
		if samePath(canonical[0], request) {
			return certificateOutput{}, fmt.Errorf("output %q would replace the CSR", out.file)
		}
	}
	// Single-file publication uses these paths directly. Pair publication
	// revalidates and locks both destinations before writing.
	if out.format != formatPEMPair {
		out.file = canonical[0]
	}
	return out, nil
}

func (m *mkcert) pemPairOutput(hosts []string, command string) (certificateOutput, error) {
	out, err := m.planCertificateOutput(hosts)
	if err == nil && out.format != formatPEMPair {
		err = fmt.Errorf("%s requires separate certificate and key PEM files", command)
	}
	return out, err
}

func (m *mkcert) validateOutputPaths(paths []string) ([]string, error) {
	validator, err := m.newOutputPathValidator()
	if err != nil {
		return nil, err
	}
	return validator.paths(paths)
}

type outputPathScope struct {
	caDir        string
	rotationDirs []string
}

type outputPathValidator struct {
	outputPathScope
	parents map[string]string
}

func (m *mkcert) outputPathScope() (outputPathScope, error) {
	caDir, err := resolvedPath(m.CAROOT)
	if err != nil {
		return outputPathScope{}, fmt.Errorf("resolve CAROOT: %w", err)
	}
	return outputPathScope{caDir: caDir, rotationDirs: m.rotationDirs}, nil
}

func (m *mkcert) newOutputPathValidator() (outputPathValidator, error) {
	scope, err := m.outputPathScope()
	return outputPathValidator{outputPathScope: scope}, err
}

func (v *outputPathValidator) paths(paths []string) ([]string, error) {
	canonical := make([]string, 0, len(paths))
	for _, path := range paths {
		target, _, err := v.inspect(path)
		if err != nil {
			return nil, err
		}
		canonical = append(canonical, target)
	}
	return canonical, nil
}

func (v *outputPathValidator) inspect(path string) (string, os.FileInfo, error) {
	base := filepath.Base(path)
	if strings.EqualFold(base, ensureLockName) {
		return "", nil, fmt.Errorf("output %q would replace a certificate renewal lock", path)
	}
	if strings.EqualFold(base, rotationStateName) || strings.EqualFold(base, rotationLockName) ||
		strings.EqualFold(base, rotationOwnerName) || strings.EqualFold(base, rotationRetirementName) {
		return "", nil, fmt.Errorf("output %q would replace CA rotation state", path)
	}
	if runtime.GOOS == "windows" && (!filepath.IsLocal(base) || strings.TrimRight(base, " .") != base) {
		return "", nil, fmt.Errorf("invalid Windows output filename %q", path)
	}
	parent := filepath.Dir(path)
	dir, cached := v.parents[parent]
	if !cached {
		var err error
		dir, err = resolvedPath(parent)
		if err != nil {
			return "", nil, fmt.Errorf("resolve output directory for %q: %w", path, err)
		}
	}
	if strings.EqualFold(base, rootName) || strings.EqualFold(base, rootKeyName) || strings.EqualFold(base, caLockName) {
		// Reserve CA filenames for the active, previous, and staged CA.
		if strings.EqualFold(dir, v.caDir) || slices.ContainsFunc(v.rotationDirs, func(ca string) bool {
			return strings.EqualFold(dir, ca)
		}) {
			return "", nil, fmt.Errorf("output %q would replace a CA file", path)
		}
	}
	if !cached {
		info, err := os.Stat(dir)
		if err != nil {
			return "", nil, fmt.Errorf("inspect output directory for %q: %w", path, err)
		}
		if !info.IsDir() {
			return "", nil, fmt.Errorf("output parent for %q is not a directory", path)
		}
		if v.parents != nil {
			v.parents[parent] = dir
		}
	}
	target := filepath.Join(dir, base)
	info, err := inspectOutput(target)
	return target, info, err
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
	_, err := inspectOutput(path)
	return err
}

func inspectOutput(path string) (os.FileInfo, error) {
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

type outputFile struct {
	path    string
	data    []byte
	mode    os.FileMode
	private bool
}

func writeFiles(outputs []outputFile) error {
	return writeFilesWithRollback(outputs, nil)
}

func writePEMPair(outputs []outputFile, acquireLock bool) error {
	// Sync both new files before ordinary issuance joins the publication queue.
	// Ensure already holds the directory locks for its reuse decision.
	return withStagedOutputs(outputs, func(staged []string) error {
		if acquireLock {
			unlock, err := lockPEMPair([]string{outputs[0].path, outputs[1].path})
			if err != nil {
				return err
			}
			defer unlock()
			if err := validateOutput(outputs[1].path); err != nil {
				return err
			}
		}
		return publishPEMPair(outputs, staged)
	})
}

func publishPEMPair(outputs []outputFile, staged []string) error {
	certPath := outputs[0].path
	if err := validateOutput(certPath); err != nil {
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

func writeFilesWithRollback(outputs []outputFile, rollback func() error) error {
	return withStagedOutputs(outputs, func(staged []string) error {
		return publishOutputs(outputs, staged, rollback)
	})
}

// Stage every file before replacing any destination.
func withStagedOutputs(outputs []outputFile, publish func([]string) error) error {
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
	return publish(staged)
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
	temp, err := os.CreateTemp(filepath.Dir(output.path), ".mkcert-*")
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
	if output.private {
		if err := restrictPrivateOutput(temp); err != nil {
			return fmt.Errorf("restrict private output permissions: %w", err)
		}
	}
	if _, err := temp.Write(output.data); err != nil {
		return err
	}
	if err := temp.Chmod(output.mode); err != nil {
		return err
	}
	return temp.Sync()
}
