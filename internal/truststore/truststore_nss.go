// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package truststore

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

	"filippo.io/mkcert/internal/certificate"
)

func brewCertutil(timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "brew", "--prefix", "nss")
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil || trustCommandTimedOut(err) {
			return "", fmt.Errorf("brew --prefix nss: %w", errors.Join(ctx.Err(), err))
		}
		return "", nil
	}
	path := filepath.Join(strings.TrimSpace(string(out)), "bin/certutil")
	if binaryExists(path) {
		return path, nil
	}
	return "", nil
}

func discoverCertutil() (string, error) {
	if runtime.GOOS == "windows" {
		// Windows certutil.exe is a different tool.
		return "", nil
	}
	if path, err := exec.LookPath("certutil"); err == nil {
		return path, nil
	}
	if runtime.GOOS == "darwin" {
		for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
			path := filepath.Join(prefix, "opt/nss/bin/certutil")
			if binaryExists(path) {
				return path, nil
			}
		}
		return brewCertutil(trustInspectTimeout)
	}
	return "", nil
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

func (m *Authority) nssTargets(includeInactive bool) []Target {
	profiles, targets := discoverNSSProfiles(includeInactive)
	if len(profiles) == 0 {
		if len(targets) > 0 {
			return targets
		}
		return []Target{{Store: "nss", Reason: DiagnosisNoProfile, Unsupported: "no browser security databases found; start the browser once to create its profile"}}
	}
	if runtime.GOOS == "windows" {
		for _, profile := range profiles {
			targets = append(targets, Target{Store: "nss", Path: profile,
				Unsupported: "NSS certutil integration is unavailable on Windows; import the CA in Firefox if needed"})
		}
		return targets
	}
	path, discoveryErr := discoverCertutil()
	var missing string
	if discoveryErr != nil {
		missing = discoveryErr.Error()
	} else if path == "" {
		missing = "NSS certutil was not found"
		if help := certutilHelp(); help != "" {
			missing += "; install it with " + help
		}
	}
	for _, profile := range profiles {
		target := Target{Store: "nss", Path: profile, Verification: "nss_ssl_ca", Unavailable: missing}
		if discoveryErr != nil {
			target.Reason = inspectionFailure(discoveryErr)
		} else if path == "" {
			target.Reason = DiagnosisMissingTool
		}
		if path != "" && m.Certificate != nil {
			target = m.nssTarget(path, profile)
		}
		targets = append(targets, target)
	}
	return targets
}

func discoverNSSProfiles(includeInactive bool) ([]string, []Target) {
	home, _ := os.UserHomeDir()
	paths := nssDatabasePaths(runtime.GOOS, home, os.Getenv("XDG_DATA_HOME"), includeInactive)
	var failures []Target
	recordFailure := func(path string, err error) {
		failures = append(failures, Target{Store: "nss", Path: path, Unavailable: err.Error(), Reason: inspectionFailure(err)})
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

func (m *Authority) nssTarget(path, profile string) Target {
	alias := m.caUniqueName()
	sha256 := certificate.Fingerprint(m.Certificate.Raw)
	// A matching nickname alone is insufficient: it may identify a different CA.
	read := func(nickname string) (present, matches bool, err error) {
		out, err := runTrustCommand(trustInspectTimeout, nil, path, "-L", "-d", profile, "-n", nickname, "-a")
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
			return false, false, fmt.Errorf("certutil -L did not return a certificate for %q", nickname)
		}
		return true, certificate.Fingerprint(cert.Bytes) == sha256, nil
	}
	findExisting := func(exclude string) (string, error) {
		out, err := runTrustCommand(trustInspectTimeout, nil, path, "-L", "-d", profile)
		if err != nil {
			return "", commandError("certutil -L", out, err)
		}
		names, err := nssNicknames(string(out))
		if err != nil {
			return "", err
		}
		for _, name := range names {
			if name == exclude {
				continue
			}
			_, same, err := read(name)
			if err != nil || same {
				return name, err
			}
		}
		return "", nil
	}
	inspect := func() (State, error) {
		present, matches, err := read(alias)
		state := State{Registered: matches}
		if err != nil {
			return state, err
		}
		if present && !matches {
			state.Detail = "nickname belongs to a different certificate"
			state.Reason = DiagnosisAliasConflict
			return state, nil
		}
		nickname := alias
		if !present {
			if m.Managed {
				nickname, err = findExisting("")
				if err != nil || nickname == "" {
					return state, err
				}
			} else {
				nickname = managedTrustAlias(m.Certificate)
				_, same, err := read(nickname)
				if err != nil || !same {
					return state, err
				}
			}
		}
		out, err := runTrustCommand(trustInspectTimeout, nil, path, "-V", "-d", profile, "-u", "L", "-n", nickname)
		if err == nil {
			state.Trusted = true
			return state, nil
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, exec.ErrWaitDelay) {
			return state, commandError("certutil -V", out, err)
		}
		for _, reason := range []string{"SEC_ERROR_UNTRUSTED", "SEC_ERROR_EXPIRED", "SEC_ERROR_INADEQUATE", "SEC_ERROR_CA_CERT_INVALID",
			"certificate is invalid:", "certificate is not valid:", "Certificate is not trusted"} {
			if bytes.Contains(out, []byte(reason)) {
				state.Detail = strings.TrimSpace(string(out))
				return state, nil
			}
		}
		return state, commandError("certutil -V", out, err)
	}
	installNew := func() (bool, error) {
		existing, err := findExisting("")
		if err != nil {
			return false, err
		}
		if existing != "" {
			return false, fmt.Errorf("preserved existing NSS certificate under nickname %q", existing)
		}
		present, _, err := read(alias)
		if err != nil {
			return false, err
		}
		if present {
			return false, fmt.Errorf("NSS nickname %q is already occupied", alias)
		}
		err = runTrustTool(path, []string{"-A", "-d", profile, "-n", alias, "-t", "C,,"}, m.Certificate.Raw)
		return err == nil, err
	}
	install := func() error {
		present, matches, err := read(alias)
		if err != nil {
			return err
		}
		if matches {
			return runTrustTool(path, []string{"-M", "-d", profile, "-t", "C,,", "-n", alias}, nil)
		}
		if present {
			return fmt.Errorf("certutil nickname %q belongs to a different certificate", alias)
		}
		return runTrustTool(path, []string{"-A", "-d", profile, "-t", "C,,", "-n", alias}, m.Certificate.Raw)
	}
	remove := func() error {
		_, matches, err := read(alias)
		if err != nil || !matches {
			return err
		}
		if m.Managed {
			existing, err := findExisting(alias)
			if err != nil {
				return err
			}
			if existing != "" {
				return fmt.Errorf("preserved NSS certificate also present under nickname %q", existing)
			}
		}
		return runTrustTool(path, []string{"-D", "-d", profile, "-n", alias}, nil)
	}
	return Target{Store: "nss", Path: profile, Verification: "nss_ssl_ca", Inspect: inspect, Install: install, Remove: remove, InstallNew: installNew}
}

func nssNicknames(output string) ([]string, error) {
	var names []string
	header := false
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "", strings.HasPrefix(line, "SSL,S/MIME,JAR/XPI"):
			continue
		case strings.HasPrefix(line, "Certificate Nickname"):
			header = true
			continue
		}
		i := strings.LastIndexAny(line, " \t")
		if !header || i < 1 || strings.Count(line[i+1:], ",") != 2 {
			return nil, fmt.Errorf("unexpected certutil certificate listing")
		}
		names = append(names, strings.TrimSpace(line[:i]))
	}
	if !header {
		return nil, fmt.Errorf("missing certutil certificate listing header")
	}
	return names, nil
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
