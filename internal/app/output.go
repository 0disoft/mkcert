package app

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"filippo.io/mkcert/internal/fileio"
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
	if out.format == formatPEMPair && fileio.SamePath(canonical[0], canonical[1]) {
		if runtime.GOOS != "windows" && canonical[0] != canonical[1] {
			return certificateOutput{}, fmt.Errorf("use exactly the same certificate and key path for combined PEM output")
		}
		return certificateOutput{format: formatCombinedPEM, file: canonical[0]}, nil
	}
	if out.format == formatCertificatePEM {
		request, err := fileio.ResolvedPath(m.csrPath)
		if err != nil {
			return certificateOutput{}, fmt.Errorf("resolve CSR path: %w", err)
		}
		if fileio.SamePath(canonical[0], request) {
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
	caDir, err := fileio.ResolvedPath(m.CAROOT)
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
	if strings.EqualFold(base, fileio.EnsureLockName) {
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
		dir, err = fileio.ResolvedPath(parent)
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
	info, err := fileio.InspectOutput(target)
	return target, info, err
}
