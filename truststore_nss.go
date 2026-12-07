// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	hasNSS       bool
	hasCertutil  bool
	certutilPath string
	firefoxPaths = []string{
		"/usr/bin/firefox",
		"/usr/bin/firefox-nightly",
		"/usr/bin/firefox-developer-edition",
		"/snap/firefox",
		"/Applications/Firefox.app",
		"/Applications/FirefoxDeveloperEdition.app",
		"/Applications/Firefox Developer Edition.app",
		"/Applications/Firefox Nightly.app",
		"C:\\Program Files\\Mozilla Firefox",
	}
)

func init() {
	allPaths := append(nssDatabasePaths(runtime.GOOS, os.Getenv("HOME"), os.Getenv("XDG_DATA_HOME"), true), firefoxPaths...)
	for _, path := range allPaths {
		if pathExists(path) {
			hasNSS = true
			break
		}
	}

	switch runtime.GOOS {
	case "darwin":
		switch {
		case binaryExists("certutil"):
			certutilPath, _ = exec.LookPath("certutil")
			hasCertutil = true
		case binaryExists("/usr/local/opt/nss/bin/certutil"):
			// Check the default Homebrew path, to save executing Ruby. #135
			certutilPath = "/usr/local/opt/nss/bin/certutil"
			hasCertutil = true
		default:
			out, err := exec.Command("brew", "--prefix", "nss").Output()
			if err == nil {
				certutilPath = filepath.Join(strings.TrimSpace(string(out)), "bin", "certutil")
				hasCertutil = pathExists(certutilPath)
			}
		}

	case "linux":
		if hasCertutil = binaryExists("certutil"); hasCertutil {
			certutilPath, _ = exec.LookPath("certutil")
		}
	}
}

func (m *mkcert) checkNSS() bool {
	if !hasCertutil {
		return false
	}
	success := true
	if forEachNSSProfile(false, func(profile string) {
		err := exec.Command(certutilPath, "-V", "-d", profile, "-u", "L", "-n", m.caUniqueName()).Run()
		if err != nil {
			success = false
		}
	}) == 0 {
		success = false
	}
	return success
}

func (m *mkcert) installNSS() bool {
	if forEachNSSProfile(false, func(profile string) {
		cmd := exec.Command(certutilPath, "-A", "-d", profile, "-t", "C,,", "-n", m.caUniqueName(), "-i", filepath.Join(m.CAROOT, rootName))
		out, err := execCertutil(cmd)
		fatalIfCmdErr(err, "certutil -A -d "+profile, out)
	}) == 0 {
		log.Printf("ERROR: no %s security databases found", NSSBrowsers)
		return false
	}
	if !m.checkNSS() {
		log.Printf("Installing in %s failed. Please report the issue with details about your environment at https://github.com/FiloSottile/mkcert/issues/new 👎", NSSBrowsers)
		log.Printf("Note that if you never started %s, you need to do that at least once.", NSSBrowsers)
		return false
	}
	return true
}

func (m *mkcert) uninstallNSS() {
	forEachNSSProfile(true, func(profile string) {
		err := exec.Command(certutilPath, "-L", "-d", profile, "-n", m.caUniqueName()).Run()
		if err != nil {
			return
		}
		cmd := exec.Command(certutilPath, "-D", "-d", profile, "-n", m.caUniqueName())
		out, err := execCertutil(cmd)
		fatalIfCmdErr(err, "certutil -D -d "+profile, out)
	})
}

// execCertutil will execute a "certutil" command and if needed re-execute
// the command with commandWithSudo to work around file permissions.
func execCertutil(cmd *exec.Cmd) ([]byte, error) {
	out, err := cmd.CombinedOutput()
	if err != nil && bytes.Contains(out, []byte("SEC_ERROR_READ_ONLY")) && runtime.GOOS != "windows" {
		origArgs := cmd.Args[1:]
		cmd = commandWithSudo(cmd.Path)
		cmd.Args = append(cmd.Args, origArgs...)
		out, err = cmd.CombinedOutput()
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

func forEachNSSProfile(includeInactive bool, f func(profile string)) (found int) {
	profiles := nssDatabasePaths(runtime.GOOS, os.Getenv("HOME"), os.Getenv("XDG_DATA_HOME"), includeInactive)
	for _, ff := range FirefoxProfiles {
		pp, _ := filepath.Glob(ff)
		profiles = append(profiles, pp...)
	}
	for _, profile := range profiles {
		if db := nssProfile(profile); db != "" {
			f(db)
			found++
		}
	}
	return
}

func nssProfile(profile string) string {
	if info, err := os.Stat(filepath.Join(profile, "cert9.db")); err == nil && info.Mode().IsRegular() {
		return "sql:" + profile
	}
	if info, err := os.Stat(filepath.Join(profile, "cert8.db")); err == nil && info.Mode().IsRegular() {
		return "dbm:" + profile
	}
	return ""
}
