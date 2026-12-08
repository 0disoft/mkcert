// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"crypto/sha1"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"howett.net/plist"
)

const systemKeychain = "/Library/Keychains/System.keychain"

type macPolicy int

const (
	macPolicyAbsent macPolicy = iota
	macPolicyDefault
	macPolicyExplicit
	macPolicyCustom
)

var macBasicOID = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x01, 0x02}
var macSSLOID = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x01, 0x03}

func (settings adminTrustSettings) policy(hash string) macPolicy {
	raw, present := settings.entries[hash]
	if !present {
		return macPolicyAbsent
	}
	entry, ok := raw.(map[string]interface{})
	if !ok {
		return macPolicyCustom
	}
	rawPolicies, present := entry["trustSettings"]
	if !present {
		return macPolicyDefault
	}
	policies, ok := rawPolicies.([]interface{})
	if !ok {
		return macPolicyCustom
	}
	if len(policies) == 0 {
		return macPolicyDefault
	}

	var basic, ssl bool
	for _, rawPolicy := range policies {
		policy, ok := rawPolicy.(map[string]interface{})
		if !ok {
			return macPolicyCustom
		}
		for key := range policy {
			switch key {
			case "kSecTrustSettingsPolicy", "kSecTrustSettingsPolicyName", "kSecTrustSettingsResult":
			default:
				return macPolicyCustom
			}
		}
		if result, present := policy["kSecTrustSettingsResult"]; present && result != uint64(1) && result != int64(1) {
			return macPolicyCustom
		}
		oid, _ := policy["kSecTrustSettingsPolicy"].([]byte)
		switch {
		case bytes.Equal(oid, macBasicOID):
			basic = true
		case bytes.Equal(oid, macSSLOID):
			ssl = true
		case len(policies) == 1 && len(policy) == 0:
			return macPolicyDefault
		case len(policies) == 1 && len(policy) == 1 && (policy["kSecTrustSettingsResult"] == uint64(1) || policy["kSecTrustSettingsResult"] == int64(1)):
			return macPolicyDefault
		default:
			return macPolicyCustom
		}
	}
	if basic && ssl && len(policies) == 2 {
		return macPolicyExplicit
	}
	return macPolicyCustom
}

func (m *mkcert) platformTarget() trustTarget {
	target := trustTarget{store: "system", path: systemKeychain, verification: "system_x509"}
	if m.caCert == nil {
		return target
	}
	// macOS indexes admin trust records by the certificate's SHA-1 digest.
	hash := fmt.Sprintf("%X", sha1.Sum(m.caCert.Raw))
	policy := func() (macPolicy, error) {
		settings, err := readAdminTrustSettings("/usr/bin/security", trustInspectTimeout)
		return settings.policy(hash), err
	}
	target.inspect = func() (trustState, error) {
		current, err := policy()
		if err != nil {
			return trustState{}, err
		}
		state, err := macCATrust(m.caCert.Raw, current != macPolicyAbsent)
		if current == macPolicyDefault {
			state.reason = diagnosisIncompletePolicy
		}
		state.repairNeeded = m.repairMacTrust && current != macPolicyExplicit
		return state, err
	}
	target.installNew = func() (bool, error) {
		current, err := policy()
		if err != nil {
			return false, err
		}
		switch {
		case current == macPolicyExplicit:
			return false, nil
		case current == macPolicyCustom:
			return false, fmt.Errorf("the CA has custom macOS administrator trust settings; review them in Keychain Access")
		case m.repairMacTrust && current == macPolicyAbsent:
			return false, fmt.Errorf("no macOS administrator trust entry for this CA; run mkcert -install first")
		case !m.repairMacTrust && current == macPolicyDefault:
			return false, fmt.Errorf("the CA already has default-only administrator trust; use -install -repair-macos-trust to replace it explicitly")
		}
		var added bool
		err = withPublicCA(m.caCert.Raw, func(path string) error {
			// Apply both per-certificate constraints in one update. The keychain
			// may already hold the certificate if a previous attempt stopped early.
			if err := runSecurity("add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-p", "basic", "-k", systemKeychain, path); err != nil {
				return err
			}
			added = current == macPolicyAbsent
			updated, err := policy()
			if err != nil {
				return err
			}
			if updated != macPolicyExplicit {
				return fmt.Errorf("could not confirm both macOS SSL and basic trust policies")
			}
			return nil
		})
		return added, err
	}
	target.install = func() error {
		_, err := target.installNew()
		return err
	}
	target.remove = func() error {
		if m.managedTrust {
			current, err := policy()
			if err != nil || current == macPolicyAbsent {
				return err
			}
			if current != macPolicyExplicit {
				return fmt.Errorf("macOS administrator trust settings changed since registration")
			}
		}
		return withPublicCA(m.caCert.Raw, func(path string) error {
			return runSecurity("remove-trusted-cert", "-d", path)
		})
	}
	return target
}

func macCATrust(der []byte, registered bool) (trustState, error) {
	state := trustState{registered: registered}
	err := withPublicCA(der, func(path string) error {
		// Evaluate this certificate as a CA anchor. Go's macOS verifier
		// constructs a TLS server policy, which rejects a CA as a server leaf.
		out, err := runTrustCommand(trustInspectTimeout, nil, "/usr/bin/security",
			"verify-cert", "-p", "basic", "-l", "-L", "-c", path)
		if err == nil {
			state.trusted = true
			return nil
		}
		detail := strings.TrimSpace(string(out))
		var exit *exec.ExitError
		if !trustCommandTimedOut(err) && errors.As(err, &exit) && exit.ExitCode() == 1 &&
			(strings.Contains(detail, "Cert Verify Result:") || strings.Contains(detail, "kSecTrustResultDeny")) {
			state.detail = detail
			return nil
		}
		return commandError("security verify-cert", out, err)
	})
	return state, err
}

type adminTrustSettings struct {
	entries map[string]interface{}
}

func readAdminTrustSettings(security string, timeout time.Duration) (adminTrustSettings, error) {
	var settings adminTrustSettings
	// security writes trust exports to a filesystem path. A private directory
	// also works when the caller's stdout is a noninteractive runner pipe.
	dir, err := os.MkdirTemp("", "mkcert-admin-trust-*")
	if err != nil {
		return settings, fmt.Errorf("create temporary directory for macOS trust settings: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "trust.plist")
	out, err := runTrustCommand(timeout, nil, security, "-q", "trust-settings-export", "-d", path)
	if err != nil {
		var exit *exec.ExitError
		if !trustCommandTimedOut(err) && errors.As(err, &exit) && exit.ExitCode() >= 0 &&
			strings.Contains(string(out), "No Trust Settings were found") {
			return settings, nil
		}
		return settings, commandError("security trust-settings-export", out, err)
	}
	out, err = os.ReadFile(path)
	if err != nil {
		return settings, fmt.Errorf("read exported macOS trust settings: %w", err)
	}
	var document map[string]interface{}
	if _, err := plist.Unmarshal(out, &document); err != nil {
		return settings, fmt.Errorf("parse admin trust settings: %w", err)
	}
	if document["trustVersion"] != uint64(1) {
		return settings, fmt.Errorf("unsupported admin trust settings version %v", document["trustVersion"])
	}
	if entry, present := document["trustList"]; present {
		var ok bool
		settings.entries, ok = entry.(map[string]interface{})
		if !ok {
			return settings, fmt.Errorf("unexpected macOS administrator trust list")
		}
	}
	return settings, nil
}

func runSecurity(args ...string) error {
	cmd := commandWithSudo(append([]string{"/usr/bin/security"}, args...)...)
	out, err := cmd.CombinedOutput()
	return commandError("security "+args[0], out, err)
}
