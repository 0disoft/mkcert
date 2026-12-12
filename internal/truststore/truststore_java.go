// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package truststore

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
)

const javaStorePass = "changeit"

func (m *Authority) javaTarget() Target {
	target := Target{Store: "java"}
	home := os.Getenv("JAVA_HOME")
	if home == "" {
		target.Unsupported = "JAVA_HOME is not set"
		target.Reason = DiagnosisNoJavaHome
		return target
	}
	tool := "keytool"
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	tool = filepath.Join(home, "bin", tool)
	target.Path = filepath.Join(home, "jre/lib/security/cacerts")
	if !fileio.Exists(target.Path) {
		target.Path = filepath.Join(home, "lib/security/cacerts")
	}
	if _, err := os.Stat(tool); err != nil {
		target.Unavailable = fmt.Sprintf("Java keytool was not found at %q", tool)
		target.Reason = DiagnosisMissingTool
		if inspectionFailure(err) == DiagnosisPermission {
			target.Reason = DiagnosisPermission
		}
		return target
	}
	if _, err := os.Stat(target.Path); err != nil {
		target.Unavailable = "no cacerts keystore found under JAVA_HOME"
		target.Reason = DiagnosisNoKeystore
		if inspectionFailure(err) == DiagnosisPermission {
			target.Reason = DiagnosisPermission
		}
		return target
	}
	if m.Managed {
		resolved, err := fileio.ResolvedPath(target.Path)
		if err != nil {
			target.Unavailable = fmt.Sprintf("resolve Java keystore: %v", err)
			return target
		}
		target.Path = resolved
	}
	target.Verification = "java_trusted_entry"
	if m.Certificate == nil {
		return target
	}

	alias := m.caUniqueName()
	sha256 := certificate.Fingerprint(m.Certificate.Raw)
	list := func() (javaEntries, error) {
		out, err := runTrustCommand(trustInspectTimeout, nil, tool, "-list", "-rfc",
			"-J-Duser.language=en", "-J-Duser.country=US",
			"-keystore", target.Path, "-storepass", javaStorePass)
		if err != nil {
			return javaEntries{}, commandError("keytool -list", out, err)
		}
		return readJavaEntries(out, alias, sha256)
	}
	target.Inspect = func() (State, error) {
		entries, err := list()
		s := State{Registered: entries.managed, Trusted: entries.trusted}
		if entries.occupied && !entries.managed {
			s.Detail = "mkcert alias is occupied by another certificate or a key entry"
			s.Reason = DiagnosisAliasConflict
		}
		return s, err
	}
	target.InstallNew = func() (bool, error) {
		entries, err := list()
		if err != nil || entries.trusted {
			return false, err
		}
		if entries.occupied {
			return false, fmt.Errorf("Java alias %q is occupied by another certificate or a key entry", alias)
		}
		args := []string{"-importcert", "-noprompt", "-keystore", target.Path, "-storepass", javaStorePass, "-alias", alias}
		err = runTrustTool(tool, args, m.Certificate.Raw)
		return err == nil, err
	}
	target.Install = func() error {
		_, err := target.InstallNew()
		return err
	}
	target.Remove = func() error {
		entries, err := list()
		if err != nil || !entries.managed {
			return err
		}
		args := []string{"-delete", "-alias", alias, "-keystore", target.Path, "-storepass", javaStorePass}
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
