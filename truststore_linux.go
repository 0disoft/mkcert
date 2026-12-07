// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func linuxStore() (string, []string) {
	switch {
	case pathExists("/etc/pki/ca-trust/source/anchors/"):
		return "/etc/pki/ca-trust/source/anchors/%s.pem", []string{"update-ca-trust", "extract"}
	case pathExists("/usr/local/share/ca-certificates/"):
		return "/usr/local/share/ca-certificates/%s.crt", []string{"update-ca-certificates"}
	case pathExists("/etc/ca-certificates/trust-source/anchors/"):
		return "/etc/ca-certificates/trust-source/anchors/%s.crt", []string{"trust", "extract-compat"}
	case pathExists("/usr/share/pki/trust/anchors"):
		return "/usr/share/pki/trust/anchors/%s.pem", []string{"update-ca-certificates"}
	default:
		return "", nil
	}
}

func (m *mkcert) platformTarget() trustTarget {
	pattern, refresh := linuxStore()
	if pattern == "" {
		return trustTarget{store: "system", unsupported: "no supported Linux anchor directory was found"}
	}
	target := trustTarget{store: "system", path: filepath.Dir(pattern), verification: "system_x509"}
	if m.caCert == nil {
		return target
	}
	current := fmt.Sprintf(pattern, strings.ReplaceAll(m.caUniqueName(), " ", "_"))
	legacy := fmt.Sprintf(pattern, "mkcert-rootCA")
	sha256 := fingerprint(m.caCert.Raw)
	// Go caches Linux system roots per process, so the post-change check must
	// run in a fresh process to inspect the updated system bundle.
	changed := false
	target.inspect = func() (trustState, error) {
		var registered bool
		for _, path := range []string{current, legacy} {
			_, matches, err := linuxAnchor(path, sha256)
			if err != nil {
				return trustState{}, err
			}
			registered = registered || matches
		}
		if !changed {
			return m.systemTrust(registered)
		}
		s := trustState{registered: registered}
		executable, err := os.Executable()
		if err != nil {
			return s, err
		}
		cmd := exec.Command(executable, "-internal-system-trust")
		cmd.Stdin = bytes.NewReader(m.caCert.Raw)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return s, commandError("verify updated system trust", out, err)
		}
		s.detail = strings.TrimSpace(string(out))
		if s.detail == "trusted" {
			s.trusted = true
			s.detail = ""
		}
		return s, nil
	}
	target.install = func() error {
		changed = true
		return withPublicCA(m.caCert.Raw, func(source string) error {
			if err := copyLinuxAnchor(source, current, sha256); err != nil {
				return err
			}
			return runLinuxStoreCommand(refresh...)
		})
	}
	target.remove = func() error {
		changed = true
		return withPublicCA(m.caCert.Raw, func(source string) error {
			var removed []string
			var operationErr error
			for _, path := range []string{current, legacy} {
				_, matches, err := linuxAnchor(path, sha256)
				if err != nil {
					operationErr = err
					break
				}
				if !matches {
					continue
				}
				if err := runLinuxStoreCommand("rm", "-f", "--", path); err != nil {
					operationErr = err
					break
				}
				removed = append(removed, path)
			}
			if len(removed) > 0 && operationErr == nil {
				operationErr = runLinuxStoreCommand(refresh...)
			}
			// Keep the matching anchors available for an idempotent retry if the
			// partial removal or the bundle update failed.
			if operationErr != nil {
				for _, path := range removed {
					operationErr = errors.Join(operationErr, copyLinuxAnchor(source, path, sha256))
				}
			}
			return operationErr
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
	return true, cert != nil && cert.Type == "CERTIFICATE" && fingerprint(cert.Bytes) == sha256 &&
		len(bytes.TrimSpace(rest)) == 0, nil
}

func copyLinuxAnchor(source, dest, sha256 string) error {
	exists, matches, err := linuxAnchor(dest, sha256)
	if err != nil || matches {
		return err
	}
	if exists {
		return fmt.Errorf("Linux anchor path %q is occupied by a different file", dest)
	}
	if err := runLinuxStoreCommand("cp", "-nT", "--", source, dest); err != nil {
		return err
	}
	if _, matches, err := linuxAnchor(dest, sha256); err != nil {
		return err
	} else if !matches {
		return fmt.Errorf("could not confirm the CA at %q", dest)
	}
	return nil
}

func runLinuxStoreCommand(args ...string) error {
	cmd := commandWithSudo(args...)
	out, err := cmd.CombinedOutput()
	return commandError(strings.Join(args, " "), out, err)
}
