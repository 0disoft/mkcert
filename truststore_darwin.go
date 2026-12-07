// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto/sha1"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"howett.net/plist"
)

const systemKeychain = "/Library/Keychains/System.keychain"

// https://github.com/golang/go/issues/24652#issuecomment-399826583
var trustSettings []interface{}
var _, _ = plist.Unmarshal(trustSettingsData, &trustSettings)
var trustSettingsData = []byte(`
<array>
	<dict>
		<key>kSecTrustSettingsPolicy</key>
		<data>
		KoZIhvdjZAED
		</data>
		<key>kSecTrustSettingsPolicyName</key>
		<string>sslServer</string>
		<key>kSecTrustSettingsResult</key>
		<integer>1</integer>
	</dict>
	<dict>
		<key>kSecTrustSettingsPolicy</key>
		<data>
		KoZIhvdjZAEC
		</data>
		<key>kSecTrustSettingsPolicyName</key>
		<string>basicX509</string>
		<key>kSecTrustSettingsResult</key>
		<integer>1</integer>
	</dict>
</array>
`)

func (m *mkcert) platformTarget() trustTarget {
	target := trustTarget{store: "system", path: systemKeychain, verification: "system_x509"}
	if m.caCert == nil {
		return target
	}
	// macOS indexes admin trust records by the certificate's SHA-1 digest.
	hash := fmt.Sprintf("%X", sha1.Sum(m.caCert.Raw))
	target.inspect = func() (trustState, error) {
		settings, err := readAdminTrustSettings()
		if err != nil {
			return trustState{}, err
		}
		_, registered := settings.entries[hash]
		return m.systemTrust(registered)
	}
	target.install = func() error {
		return withPublicCA(m.caCert.Raw, func(path string) error {
			if err := runSecurity("add-trusted-cert", "-d", "-k", systemKeychain, path); err != nil {
				return err
			}
			// Keep the existing explicit policy for macOS. Removing the export and
			// import requires a native equivalence test across supported versions.
			return applyExplicitMacTrust(hash)
		})
	}
	target.remove = func() error {
		return withPublicCA(m.caCert.Raw, func(path string) error {
			return runSecurity("remove-trusted-cert", "-d", path)
		})
	}
	return target
}

type adminTrustSettings struct {
	document map[string]interface{}
	entries  map[string]interface{}
}

func readAdminTrustSettings() (adminTrustSettings, error) {
	var settings adminTrustSettings
	// -q suppresses the success message so stdout contains only the plist.
	// Reading the admin domain does not require running security with sudo.
	out, err := exec.Command("/usr/bin/security", "-q", "trust-settings-export", "-d", "/dev/stdout").Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			if strings.Contains(string(exit.Stderr), "No Trust Settings were found") {
				return settings, nil
			}
			return settings, commandError("security trust-settings-export", exit.Stderr, err)
		}
		return settings, err
	}
	if _, err := plist.Unmarshal(out, &settings.document); err != nil {
		return settings, fmt.Errorf("parse admin trust settings: %w", err)
	}
	if settings.document["trustVersion"] != uint64(1) {
		return settings, fmt.Errorf("unsupported admin trust settings version %v", settings.document["trustVersion"])
	}
	settings.entries, _ = settings.document["trustList"].(map[string]interface{})
	return settings, nil
}

func applyExplicitMacTrust(hash string) error {
	settings, err := readAdminTrustSettings()
	if err != nil {
		return err
	}
	entry, exists := settings.entries[hash].(map[string]interface{})
	if !exists {
		return fmt.Errorf("the CA was not found in the exported admin trust settings")
	}
	entry["trustSettings"] = trustSettings
	data, err := plist.MarshalIndent(settings.document, plist.XMLFormat, "\t")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp("", "mkcert-trust-settings-*.plist")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return runSecurity("trust-settings-import", "-d", file.Name())
}

func runSecurity(args ...string) error {
	cmd := commandWithSudo(append([]string{"/usr/bin/security"}, args...)...)
	out, err := cmd.CombinedOutput()
	return commandError("security "+args[0], out, err)
}
