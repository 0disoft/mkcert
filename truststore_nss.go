// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	trustInspectTimeout = 30 * time.Second
	trustChangeTimeout  = 90 * time.Second
)

func discoverCertutil() string {
	if runtime.GOOS == "windows" {
		// Windows certutil.exe is a different tool.
		return ""
	}
	if path, err := exec.LookPath("certutil"); err == nil {
		return path
	}
	if runtime.GOOS == "darwin" {
		for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
			path := filepath.Join(prefix, "opt/nss/bin/certutil")
			if binaryExists(path) {
				return path
			}
		}
		if out, err := exec.Command("brew", "--prefix", "nss").Output(); err == nil {
			path := filepath.Join(strings.TrimSpace(string(out)), "bin/certutil")
			if binaryExists(path) {
				return path
			}
		}
	}
	return ""
}

func certutilHelp() string {
	switch {
	case runtime.GOOS == "darwin":
		return "brew install nss"
	case binaryExists("apt"):
		return "apt install libnss3-tools"
	case binaryExists("yum"):
		return "yum install nss-tools"
	case binaryExists("zypper"):
		return "zypper install mozilla-nss-tools"
	default:
		return ""
	}
}

func (m *mkcert) nssTargets(includeInactive bool) []trustTarget {
	profiles, targets := discoverNSSProfiles(includeInactive)
	if len(profiles) == 0 {
		if len(targets) > 0 {
			return targets
		}
		return []trustTarget{{store: "nss", unsupported: "no browser security databases found; start the browser once to create its profile"}}
	}
	if runtime.GOOS == "windows" {
		for _, profile := range profiles {
			targets = append(targets, trustTarget{store: "nss", path: profile,
				unsupported: "NSS certutil integration is unavailable on Windows; import the CA in Firefox if needed"})
		}
		return targets
	}
	path := discoverCertutil()
	var missing string
	if path == "" {
		missing = "NSS certutil was not found"
		if help := certutilHelp(); help != "" {
			missing += "; install it with " + help
		}
	}
	for _, profile := range profiles {
		target := trustTarget{store: "nss", path: profile, verification: "nss_ssl_ca", unavailable: missing}
		if path != "" && m.caCert != nil {
			target = m.nssTarget(path, profile)
		}
		targets = append(targets, target)
	}
	return targets
}

func discoverNSSProfiles(includeInactive bool) ([]string, []trustTarget) {
	home, _ := os.UserHomeDir()
	paths := nssDatabasePaths(runtime.GOOS, home, os.Getenv("XDG_DATA_HOME"), includeInactive)
	var failures []trustTarget
	recordFailure := func(path string, err error) {
		failures = append(failures, trustTarget{store: "nss", path: path, unavailable: err.Error()})
	}
	if home != "" {
		var directories []string
		switch runtime.GOOS {
		case "darwin":
			directories = []string{"Library/Application Support/Firefox/Profiles"}
		case "windows":
			directories = []string{"AppData/Roaming/Mozilla/Firefox/Profiles"}
		default:
			directories = []string{".mozilla/firefox", "snap/firefox/common/.mozilla/firefox"}
		}
		for _, dir := range directories {
			dir = filepath.Join(home, dir)
			children, err := os.ReadDir(dir)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				recordFailure(dir, err)
			}
			for _, child := range children {
				if child.IsDir() || child.Type()&os.ModeSymlink != 0 {
					paths = append(paths, filepath.Join(dir, child.Name()))
				}
			}
		}
	}
	var profiles []string
	seen := make(map[string]bool)
	for _, path := range paths {
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
		profile, err := nssProfile(path)
		if err != nil {
			recordFailure(path, err)
		} else if profile != "" && !seen[profile] {
			profiles = append(profiles, profile)
			seen[profile] = true
		}
	}
	return profiles, failures
}

func (m *mkcert) nssTarget(path, profile string) trustTarget {
	alias := m.caUniqueName()
	sha256 := fingerprint(m.caCert.Raw)
	// A matching nickname alone is insufficient: it may identify a different CA.
	read := func() (present, matches bool, err error) {
		out, err := runTrustCommand(trustInspectTimeout, nil, path, "-L", "-d", profile, "-n", alias, "-a")
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, exec.ErrWaitDelay) {
				return false, false, commandError("certutil -L", out, err)
			}
			if bytes.Contains(out, []byte("SEC_ERROR_UNKNOWN_CERT")) || bytes.Contains(out, []byte("PR_FILE_NOT_FOUND_ERROR")) &&
				bytes.Contains(out, []byte("Could not find cert:")) {
				return false, false, nil
			}
			return false, false, commandError("certutil -L", out, err)
		}
		cert, _ := pem.Decode(out)
		if cert == nil || cert.Type != "CERTIFICATE" {
			return false, false, fmt.Errorf("certutil -L did not return a certificate for %q", alias)
		}
		return true, fingerprint(cert.Bytes) == sha256, nil
	}
	inspect := func() (trustState, error) {
		present, matches, err := read()
		state := trustState{registered: matches}
		if err != nil || !present {
			return state, err
		}
		if !matches {
			state.detail = "nickname belongs to a different certificate"
			return state, nil
		}
		out, err := runTrustCommand(trustInspectTimeout, nil, path, "-V", "-d", profile, "-u", "L", "-n", alias)
		if err == nil {
			state.trusted = true
			return state, nil
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, exec.ErrWaitDelay) {
			return state, commandError("certutil -V", out, err)
		}
		for _, reason := range []string{"SEC_ERROR_UNTRUSTED", "SEC_ERROR_EXPIRED", "SEC_ERROR_INADEQUATE", "SEC_ERROR_CA_CERT_INVALID",
			"certificate is invalid:", "certificate is not valid:", "Certificate is not trusted"} {
			if bytes.Contains(out, []byte(reason)) {
				state.detail = strings.TrimSpace(string(out))
				return state, nil
			}
		}
		return state, commandError("certutil -V", out, err)
	}
	install := func() error {
		present, matches, err := read()
		if err != nil {
			return err
		}
		if matches {
			return runTrustTool(path, []string{"-M", "-d", profile, "-t", "C,,", "-n", alias}, nil)
		}
		if present {
			return fmt.Errorf("certutil nickname %q belongs to a different certificate", alias)
		}
		return runTrustTool(path, []string{"-A", "-d", profile, "-t", "C,,", "-n", alias}, m.caCert.Raw)
	}
	remove := func() error {
		_, matches, err := read()
		if err != nil || !matches {
			return err
		}
		return runTrustTool(path, []string{"-D", "-d", profile, "-n", alias}, nil)
	}
	return trustTarget{store: "nss", path: profile, verification: "nss_ssl_ca", inspect: inspect, install: install, remove: remove}
}

// Optional tools and their stores are discovered from the user's environment.
// Run them with mkcert's current privileges.
func runTrustTool(path string, args []string, input []byte) error {
	out, err := runTrustCommand(trustChangeTimeout, input, path, args...)
	label := filepath.Base(path)
	if len(args) > 0 {
		label += " " + args[0]
	}
	return commandError(label, out, err)
}

func runTrustCommand(timeout time.Duration, input []byte, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, args...)
	// Bound pipe draining even if a child of the tool still holds a pipe open.
	cmd.WaitDelay = 2 * time.Second
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("%w: %w", ctx.Err(), err)
	}
	return out, err
}

func nssDatabasePaths(platform, home, dataHome string, includeInactive bool) []string {
	var paths []string
	var legacy string
	if home != "" {
		legacy = filepath.Join(home, ".pki/nssdb")
	}
	if platform != "linux" {
		if legacy != "" {
			return []string{legacy}
		}
		return nil
	}
	// Chromium M146 selects an existing legacy directory, even if the
	// browser has not initialized a database in it yet. Otherwise it uses
	// XDG_DATA_HOME (defaulting to $HOME/.local/share).
	// https://github.com/chromium/chromium/blob/main/crypto/nss_util.cc
	info, err := os.Stat(legacy)
	legacyExists := err == nil && info.IsDir()
	if legacy != "" && (legacyExists || includeInactive) {
		paths = append(paths, legacy)
	}
	if dataHome == "" && home != "" {
		dataHome = filepath.Join(home, ".local/share")
	}
	if dataHome != "" && (!legacyExists || includeInactive) {
		current := filepath.Join(dataHome, "pki/nssdb")
		if !legacyExists || current != legacy {
			paths = append(paths, current)
		}
	}
	if home != "" {
		paths = append(paths, filepath.Join(home, "snap/chromium/current/.pki/nssdb"))
	}
	return append(paths, "/etc/pki/nssdb") // CentOS 7
}

func nssProfile(profile string) (string, error) {
	dir, err := os.Stat(profile)
	if errors.Is(err, os.ErrNotExist) || err == nil && !dir.IsDir() {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, db := range []struct{ name, prefix string }{{"cert9.db", "sql:"}, {"cert8.db", "dbm:"}} {
		path := filepath.Join(profile, db.name)
		info, err := os.Stat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return "", err
		case !info.Mode().IsRegular():
			return "", fmt.Errorf("%q is not a regular NSS database file", path)
		default:
			return db.prefix + profile, nil
		}
	}
	return "", nil
}
