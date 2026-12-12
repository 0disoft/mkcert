// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package truststore

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
)

func linuxStore() (string, []string) {
	switch {
	case fileio.Exists("/etc/pki/ca-trust/source/anchors/"):
		return "/etc/pki/ca-trust/source/anchors/%s.pem", []string{"update-ca-trust", "extract"}
	case fileio.Exists("/usr/local/share/ca-certificates/"):
		return "/usr/local/share/ca-certificates/%s.crt", []string{"update-ca-certificates"}
	case fileio.Exists("/etc/ca-certificates/trust-source/anchors/"):
		return "/etc/ca-certificates/trust-source/anchors/%s.crt", []string{"trust", "extract-compat"}
	case fileio.Exists("/usr/share/pki/trust/anchors"):
		return "/usr/share/pki/trust/anchors/%s.pem", []string{"update-ca-certificates"}
	default:
		return "", nil
	}
}

func (m *Authority) platformTarget() Target {
	pattern, refresh := linuxStore()
	if pattern == "" {
		return Target{Store: "system", Unsupported: "no supported Linux anchor directory was found"}
	}
	target := Target{Store: "system", Path: filepath.Dir(pattern), Verification: "system_x509"}
	if m.Certificate == nil {
		return target
	}
	current := fmt.Sprintf(pattern, strings.ReplaceAll(m.caUniqueName(), " ", "_"))
	paths := []string{current}
	if !m.Managed {
		paths = append(paths, fmt.Sprintf(pattern, "mkcert-rootCA"))
	}
	sha256 := certificate.Fingerprint(m.Certificate.Raw)
	// Go caches Linux system roots per process, so the post-change check must
	// run in a fresh process to inspect the updated system bundle.
	changed := false
	target.Inspect = func() (State, error) {
		var registered bool
		for _, path := range paths {
			_, matches, err := linuxAnchor(path, sha256)
			if err != nil {
				return State{}, err
			}
			registered = registered || matches
		}
		if !changed {
			return m.systemTrust(registered)
		}
		s := State{Registered: registered}
		executable, err := os.Executable()
		if err != nil {
			return s, err
		}
		cmd := exec.Command(executable, "-internal-system-trust")
		cmd.Stdin = bytes.NewReader(m.Certificate.Raw)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return s, commandError("verify updated system trust", out, err)
		}
		s.Detail = strings.TrimSpace(string(out))
		if s.Detail == "trusted" {
			s.Trusted = true
			s.Detail = ""
		}
		return s, nil
	}
	target.InstallNew = func() (bool, error) {
		changed = true
		var added bool
		err := withPublicCA(m.Certificate.Raw, func(source string) error {
			created, err := copyLinuxAnchor(source, current, sha256)
			if err != nil {
				return err
			}
			added = created
			if m.Managed && !added {
				return nil
			}
			if _, err := runLinuxStoreCommand(refresh...); err != nil {
				if !created {
					return err
				}
				if _, rollbackErr := removeLinuxAnchor(current, sha256); rollbackErr != nil {
					return errors.Join(err, fmt.Errorf("roll back Linux anchor %q: %w", current, rollbackErr))
				}
				added = false
				return errors.Join(err, restoreLinuxBundle(refresh))
			}
			return nil
		})
		return added, err
	}
	target.Install = func() error {
		_, err := target.InstallNew()
		return err
	}
	target.Remove = func() error {
		changed = true
		return withPublicCA(m.Certificate.Raw, func(source string) error {
			var removed []string
			var operationErr error
			for _, path := range paths {
				didRemove, err := removeLinuxAnchor(path, sha256)
				if err != nil {
					operationErr = err
					break
				}
				if didRemove {
					removed = append(removed, path)
				}
			}
			refreshAttempted := len(removed) > 0 && operationErr == nil
			if refreshAttempted {
				_, operationErr = runLinuxStoreCommand(refresh...)
			}
			if operationErr == nil {
				return nil
			}
			var rollbackErr error
			for _, path := range removed {
				if _, err := copyLinuxAnchor(source, path, sha256); err != nil {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore Linux anchor %q: %w", path, err))
				}
			}
			if refreshAttempted && rollbackErr == nil {
				rollbackErr = restoreLinuxBundle(refresh)
			}
			return errors.Join(operationErr, rollbackErr)
		})
	}
	return target
}

func linuxAnchor(path, sha256 string) (exists, matches bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if !info.Mode().IsRegular() {
		return true, false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return true, false, err
	}
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
		return true, false, nil
	}
	cert, rest := pem.Decode(data)
	return true, cert != nil && cert.Type == "CERTIFICATE" && certificate.Fingerprint(cert.Bytes) == sha256 &&
		len(bytes.TrimSpace(rest)) == 0, nil
}

func copyLinuxAnchor(source, dest, sha256 string) (created bool, err error) {
	exists, matches, err := linuxAnchor(dest, sha256)
	if err != nil || matches {
		return false, err
	}
	if exists {
		return false, fmt.Errorf("Linux anchor path %q is occupied by a different file", dest)
	}
	// With no-clobber, verbose stdout distinguishes our copy from a skipped
	// copy when another invocation has already created a matching anchor.
	out, err := runLinuxStoreCommand("cp", "-nTv", "--", source, dest)
	if err != nil {
		return false, err
	}
	if _, matches, err := linuxAnchor(dest, sha256); err != nil {
		return false, err
	} else if !matches {
		return false, fmt.Errorf("could not confirm the CA at %q", dest)
	}
	return len(out) > 0, nil
}

func removeLinuxAnchor(path, sha256 string) (removed bool, err error) {
	_, matches, err := linuxAnchor(path, sha256)
	if err != nil || !matches {
		return false, err
	}
	_, err = runLinuxStoreCommand("rm", "-f", "--", path)
	return err == nil, err
}

func restoreLinuxBundle(refresh []string) error {
	if _, err := runLinuxStoreCommand(refresh...); err != nil {
		return fmt.Errorf("refresh Linux trust after restoring anchors: %w", err)
	}
	return nil
}

func runLinuxStoreCommand(args ...string) ([]byte, error) {
	cmd := commandWithSudo(args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		out := bytes.Join([][]byte{stdout.Bytes(), stderr.Bytes()}, []byte("\n"))
		return nil, commandError(strings.Join(args, " "), out, err)
	}
	return stdout.Bytes(), nil
}
