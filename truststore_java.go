// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const javaStorePass = "changeit"

func (m *mkcert) javaTarget() trustTarget {
	target := trustTarget{store: "java"}
	home := os.Getenv("JAVA_HOME")
	if home == "" {
		target.unsupported = "JAVA_HOME is not set"
		target.reason = diagnosisNoJavaHome
		return target
	}
	tool := "keytool"
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	tool = filepath.Join(home, "bin", tool)
	target.path = filepath.Join(home, "jre/lib/security/cacerts")
	if !pathExists(target.path) {
		target.path = filepath.Join(home, "lib/security/cacerts")
	}
	if _, err := os.Stat(tool); err != nil {
		target.unavailable = fmt.Sprintf("Java keytool was not found at %q", tool)
		target.reason = diagnosisMissingTool
		if inspectionFailure(err) == diagnosisPermission {
			target.reason = diagnosisPermission
		}
		return target
	}
	if _, err := os.Stat(target.path); err != nil {
		target.unavailable = "no cacerts keystore found under JAVA_HOME"
		target.reason = diagnosisNoKeystore
		if inspectionFailure(err) == diagnosisPermission {
			target.reason = diagnosisPermission
		}
		return target
	}
	if m.managedTrust {
		resolved, err := resolvedPath(target.path)
		if err != nil {
			target.unavailable = fmt.Sprintf("resolve Java keystore: %v", err)
			return target
		}
		target.path = resolved
	}
	target.verification = "java_trusted_entry"
	if m.caCert == nil {
		return target
	}

	alias := m.caUniqueName()
	sha256 := fingerprint(m.caCert.Raw)
	list := func() (javaEntries, error) {
		out, err := runTrustCommand(trustInspectTimeout, nil, tool, "-list", "-rfc",
			"-J-Duser.language=en", "-J-Duser.country=US",
			"-keystore", target.path, "-storepass", javaStorePass)
		if err != nil {
			return javaEntries{}, commandError("keytool -list", out, err)
		}
		return readJavaEntries(out, alias, sha256)
	}
	target.inspect = func() (trustState, error) {
		entries, err := list()
		s := trustState{registered: entries.managed, trusted: entries.trusted}
		if entries.occupied && !entries.managed {
			s.detail = "mkcert alias is occupied by another certificate or a key entry"
			s.reason = diagnosisAliasConflict
		}
		return s, err
	}
	target.installNew = func() (bool, error) {
		entries, err := list()
		if err != nil || entries.trusted {
			return false, err
		}
		if entries.occupied {
			return false, fmt.Errorf("Java alias %q is occupied by another certificate or a key entry", alias)
		}
		args := []string{"-importcert", "-noprompt", "-keystore", target.path, "-storepass", javaStorePass, "-alias", alias}
		err = runTrustTool(tool, args, m.caCert.Raw)
		return err == nil, err
	}
	target.install = func() error {
		_, err := target.installNew()
		return err
	}
	target.remove = func() error {
		entries, err := list()
		if err != nil || !entries.managed {
			return err
		}
		args := []string{"-delete", "-alias", alias, "-keystore", target.path, "-storepass", javaStorePass}
		return runTrustTool(tool, args, nil)
	}
	return target
}

type javaEntries struct {
	occupied bool // includes key entries, which mkcert must leave alone
	managed  bool // the expected alias contains this exact trusted certificate
	trusted  bool // the CA is a trustedCertEntry under any alias
}

func readJavaEntries(output []byte, managedAlias, sha256 string) (javaEntries, error) {
	var result javaEntries
	var alias, entryType string
	var certificate strings.Builder
	sawStore, readingPEM := false, false
	lines := bufio.NewScanner(bytes.NewReader(output))
	for lines.Scan() {
		line := lines.Text()
		switch {
		case readingPEM:
			certificate.WriteString(line + "\n")
			if line == "-----END CERTIFICATE-----" {
				readingPEM = false
				if entryType == "trustedCertEntry" && pemContainsCertificate([]byte(certificate.String()), sha256) {
					result.trusted = true
					if strings.EqualFold(alias, managedAlias) {
						result.managed = true
					}
				}
			}
		case strings.HasPrefix(line, "Keystore type:"):
			sawStore = true
		case strings.HasPrefix(line, "Alias name: "):
			alias = strings.TrimPrefix(line, "Alias name: ")
			entryType = ""
			result.occupied = result.occupied || strings.EqualFold(alias, managedAlias)
		case strings.HasPrefix(line, "Entry type: "):
			entryType = strings.TrimPrefix(line, "Entry type: ")
		case line == "-----BEGIN CERTIFICATE-----":
			readingPEM = true
			certificate.Reset()
			certificate.WriteString(line + "\n")
		}
	}
	if err := lines.Err(); err != nil {
		return result, err
	}
	if !sawStore || readingPEM {
		return result, fmt.Errorf("unexpected keytool -list -rfc output")
	}
	return result, nil
}
