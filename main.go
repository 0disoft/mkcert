// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Command mkcert is a simple zero-config tool to make development certificates.
package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const shortUsage = `Usage of mkcert:

	$ mkcert -install
	Install the local CA in the system trust store.

	$ mkcert example.org
	Generate "example.org.pem" and "example.org-key.pem".

	$ mkcert example.com myapp.dev localhost 127.0.0.1 ::1
	Generate "example.com+4.pem" and "example.com+4-key.pem".

	$ mkcert "*.example.it"
	Generate "_wildcard.example.it.pem" and "_wildcard.example.it-key.pem".

	$ mkcert -uninstall
	Uninstall the local CA (but do not delete it).

	$ mkcert -status
	Check the local CA and its trust stores.

	$ mkcert -ensure localhost
	Reuse a valid PEM certificate and key, or issue a fresh pair.

`

const advancedUsage = `Advanced options:

	-cert-file FILE, -key-file FILE, -p12-file FILE
	    Customize the output paths.

	-client
	    Generate a certificate for client authentication.

	-ecdsa
	    Generate a certificate with an ECDSA key.

	-pkcs12
	    Generate a ".p12" PKCS #12 file, also know as a ".pfx" file,
	    containing certificate and key for legacy applications.

	-csr CSR
	    Generate a certificate based on the supplied CSR. Conflicts with
	    all other flags and arguments except -install, -cert-file and -days.

	-days N
	    Set a shorter certificate lifetime in days. The CA expiration
	    and mkcert's default lifetime also limit the result.

	-ensure [-json]
	    Reuse a valid, matching pair of separate certificate and key PEM files.
	    Issue a new pair when the files are missing, unsuitable or near expiry.

	-plan [-json] NAME...
	    Preview the decision -ensure would make for a PEM pair.

	[-plan | -check] -config FILE [-entry ID]... [-json]
	    Apply or preview a project configuration, or check whether it needs
	    issuance (exit 3). Repeat -entry to select certificates by ID.

	-status [-json]
	    Report the local CA and trust store status without changing them.
	    Use -json for machine-readable output.

	-diagnose [-json]
	    Inspect local trust and report reasons and suggested next steps.
	-diagnose -config FILE [-entry ID]... [-live [-timeout DURATION]] [-json]
	    Inspect trust and project PEM files together. Add -live to check the
	    running TLS endpoints declared by a version 2 or later project.

	-install -repair-macos-trust
	    Complete a legacy default-only trust entry for the local CA on macOS.

	-export-ca [-overlap] [-cert-file FILE] [-json]
	    Export the active public CA, plus the other root during CA overlap.

	-verify-tls HOST:PORT [-timeout DURATION] [-config FILE -entry ID] [-json]
	    Verify the server against the active CA and optionally compare its leaf
	    certificate with a project output. The default network timeout is 5s.

	-verify-project -config FILE [-entry ID]... [-timeout DURATION] [-json]
	                [-ca-bundle FILE -sha256 FINGERPRINT] [-mtls [-require-client-cert]] [-wait]
	    Verify project TLS endpoints against the active CA or a pinned public
	    CA. Add -mtls to use configured client credentials and health paths.
	    Add -require-client-cert to also require a TLS rejection without credentials.
	    Add -wait to wait for refused connections or stale server certificates.
	    The shared timeout is 5s by default.

	-deploy-project plan|apply|recover -config FILE [-timeout DURATION] [-json]
	    Preview, apply, or recover a version 4 or later Docker Compose certificate
	    deployment. Restart changed services and verify the served leaf
	    certificates. On failure, restore the prior PEM pairs and verify them.

	-check-project-ready -config FILE [-timeout DURATION] [-json]
	    Require project TLS and the Node runtime probes in a version 5
	    Compose project to pass. Supports -mtls and -ca-bundle with -sha256.
	    With -mtls, -require-client-cert also checks unauthenticated rejection.

	[-plan] -trust-ca FILE -sha256 FINGERPRINT [-json]
	    Verify and register a public CA, recording the entries added.

	[-plan] -untrust-ca FINGERPRINT [-json]
	    Remove the recorded trust entries for that public CA.

	-rotate-ca ACTION [-next-caroot DIR] [-sha256 FINGERPRINT] [-json]
	-rotate-ca status [-check-trust] [-json]
	-rotate-ca migrate [-json]
	-rotate-ca retire -sha256 FINGERPRINT [-config FILE [-entry ID]... [-timeout DURATION] [-mtls [-require-client-cert]]] [-json]
	-rotate-ca retire -sha256 FINGERPRINT -config FILE -require-project-ready [-timeout DURATION] [-mtls] [-json]
	    Prepare, inspect, activate, roll back, or retire a local CA rotation.
	    Require the Compose rollout and live project checks with -require-project-ready.

	-CAROOT
	    Print the CA certificate and key storage location.

	$CAROOT (environment variable)
	    Set the CA certificate and key storage location. (This allows
	    maintaining multiple local CAs in parallel.)

	$TRUST_STORES (environment variable)
	    A comma-separated list of trust stores to install the local
	    root CA into. Options are: "system", "java" and "nss" (includes
	    Firefox). Autodetected by default. Use "none" to skip trust stores.

`

// Version can be set at link time to override debug.BuildInfo.Main.Version,
// which is "(devel)" when building from within the module. See
// golang.org/issue/29814 and golang.org/issue/29228.
var Version string

func main() {
	log.SetFlags(0)
	if len(os.Args) == 2 && os.Args[1] == "-internal-system-trust" {
		if err := verifySystemTrustInput(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 1 {
		fmt.Print(shortUsage)
		return
	}
	command, err := parseCommand(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if command == nil {
			os.Exit(2) // flag parsing already printed its diagnostic and usage
		}
		log.Fatalf("ERROR: %s", err)
	}
	if err := command.run(os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, errProjectNeedsIssuance) {
			os.Exit(3)
		}
		if errors.Is(err, errManagedExternalVerificationRequired) {
			os.Exit(4)
		}
		log.Printf("ERROR: %s", err)
		os.Exit(1)
	}
}

const rootName = "rootCA.pem"
const rootKeyName = "rootCA-key.pem"
const caLockName = ".mkcert-ca.lock"

type mkcert struct {
	installMode                                    bool
	repairMacTrust                                 bool
	diagnoseLive                                   bool
	jsonOutput                                     bool
	planMode                                       bool
	configFile                                     string
	deployMode                                     string
	projectEntries                                 []string
	exportOverlap                                  bool
	verifyTLSAddress                               string
	verifyProject                                  bool
	checkProjectReady                              bool
	verifyMTLS, verifyWait                         bool
	requireClientCert, requireProjectReady         bool
	verifyCABundle                                 string
	verifyTLSTimeout                               time.Duration
	days                                           int
	pkcs12, ecdsa, client                          bool
	keyFile, certFile, p12File                     string
	csrPath                                        string
	publicTrustFile, publicUntrust, expectedSHA256 string
	nextCAROOT                                     string
	checkRotationTrust                             bool
	managedTrust                                   bool
	recoverRotationCA                              bool

	CAROOT       string
	caCert       *x509.Certificate
	rotationDirs []string
	issuer       caSelection
}

func (m *mkcert) execute(action commandAction, args []string, stdout io.Writer) error {
	switch action {
	case commandTrustCA, commandUntrustCA:
		return m.runPublicTrust(action, stdout)
	case commandRotationPrepare, commandRotationStatus, commandRotationActivate,
		commandRotationRollback, commandRotationRetire, commandRotationMigrate:
		return m.runRotation(action, stdout)
	case commandVerifyProject:
		return m.runProjectTLSVerification(stdout)
	case commandCheckProjectReady:
		return m.runProjectReadiness(stdout, runDockerCompose)
	case commandVerifyTLS:
		return m.runTLSVerification(stdout)
	}
	if err := m.selectCA(); err != nil {
		return err
	}
	switch action {
	case commandExportCA:
		return m.exportCA(stdout)
	case commandProjectDeploy:
		return m.runProjectDeployment(stdout, runDockerCompose)
	case commandProjectPlan, commandProjectCheck:
		return m.runProject(action, nil, stdout)
	case commandPlan:
		tpl, hosts, err := m.leafTemplate(args)
		if err != nil {
			return err
		}
		out, err := m.pemPairOutput(hosts, "-plan")
		if err != nil {
			return err
		}
		return m.planCertificate(tpl, out, stdout)
	}
	selection, err := parseTrustStores(os.Getenv("TRUST_STORES"))
	if err != nil {
		return err
	}
	switch action {
	case commandProjectApply:
		return m.runProject(action, selection, stdout)
	case commandRepairTrust:
		if !selection["system"] {
			return fmt.Errorf("-repair-macos-trust requires the system trust store")
		}
		found, err := m.loadCommandCA(false)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("no local CA certificate found in CAROOT; run mkcert -install first")
		}
		return m.reportTrust(trustSelection{"system": true}, installTrust)
	case commandStatus:
		return m.status(stdout, selection, m.jsonOutput)
	case commandDiagnose:
		return m.diagnose(stdout, selection, m.jsonOutput)
	case commandProjectDiagnose:
		return m.runProjectDiagnosis(selection, stdout)
	case commandUninstall:
		found, err := m.loadCommandCA(false)
		if err != nil {
			return err
		}
		if found {
			return m.reportTrust(selection, uninstallTrust)
		}
		log.Print("No local CA certificate found; no trust stores changed.")
		return nil
	case commandInstall:
		if _, err := m.loadCommandCA(true); err != nil {
			return err
		}
		return m.prepareTrust(selection)
	case commandEnsure, commandIssue:
		return m.executeIssuance(action, args, selection, stdout)
	default:
		return fmt.Errorf("invalid command action %d", action)
	}
}

func (m *mkcert) executeIssuance(action commandAction, args []string, selection trustSelection, stdout io.Writer) error {
	var tpl *x509.Certificate
	var hosts []string
	var err error
	if m.csrPath != "" {
		tpl, hosts, err = readCSR(m.csrPath)
	} else {
		tpl, hosts, err = m.leafTemplate(args)
	}
	if err != nil {
		return err
	}
	out, err := m.planCertificateOutput(hosts)
	if err != nil {
		return err
	}
	if action == commandEnsure {
		if out.format != formatPEMPair {
			return fmt.Errorf("-ensure requires separate certificate and key PEM files")
		}
		return m.ensureCertificate(tpl, out, selection, stdout)
	}
	signer, err := m.loadSigningCA(true)
	if err != nil {
		return err
	}
	if err := setLeafValidity(tpl, m.caCert, time.Now(), m.days); err != nil {
		return err
	}
	if err := m.prepareTrust(selection); err != nil {
		return err
	}
	return m.issueCert(tpl, hosts, out, signer)
}

func (m *mkcert) prepareTrust(selection trustSelection) error {
	if m.installMode {
		return m.reportTrust(selection, installTrust)
	}
	m.warnIfUntrusted(selection)
	return nil
}

func getCAROOT() string {
	if env := os.Getenv("CAROOT"); env != "" {
		return env
	}

	return defaultCAROOT()
}

func defaultCAROOT() string {
	var dir string
	switch {
	case runtime.GOOS == "windows":
		dir = os.Getenv("LocalAppData")
		if dir == "" {
			return ""
		}
	case os.Getenv("XDG_DATA_HOME") != "":
		dir = os.Getenv("XDG_DATA_HOME")
	case runtime.GOOS == "darwin":
		dir = os.Getenv("HOME")
		if dir == "" {
			return ""
		}
		dir = filepath.Join(dir, "Library", "Application Support")
	default: // Unix
		dir = os.Getenv("HOME")
		if dir == "" {
			return ""
		}
		dir = filepath.Join(dir, ".local", "share")
	}
	return filepath.Join(dir, "mkcert")
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
