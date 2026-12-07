// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Command mkcert is a simple zero-config tool to make development certificates.
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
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

	-status [-json]
	    Report the local CA and trust store status without changing them.
	    Use -json for machine-readable output.

	-export-ca [-cert-file FILE]
	    Write the public local CA as PEM to stdout or to FILE.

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
	var (
		installFlag   = flag.Bool("install", false, "")
		uninstallFlag = flag.Bool("uninstall", false, "")
		pkcs12Flag    = flag.Bool("pkcs12", false, "")
		ecdsaFlag     = flag.Bool("ecdsa", false, "")
		clientFlag    = flag.Bool("client", false, "")
		helpFlag      = flag.Bool("help", false, "")
		carootFlag    = flag.Bool("CAROOT", false, "")
		csrFlag       = flag.String("csr", "", "")
		certFileFlag  = flag.String("cert-file", "", "")
		keyFileFlag   = flag.String("key-file", "", "")
		p12FileFlag   = flag.String("p12-file", "", "")
		versionFlag   = flag.Bool("version", false, "")
		statusFlag    = flag.Bool("status", false, "")
		jsonFlag      = flag.Bool("json", false, "")
		ensureFlag    = flag.Bool("ensure", false, "")
		exportCAFlag  = flag.Bool("export-ca", false, "")
		daysFlag      = flag.Int("days", 0, "")
	)
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), shortUsage)
		fmt.Fprintln(flag.CommandLine.Output(), `For more options, run "mkcert -help".`)
	}
	flag.Parse()
	if *jsonFlag && !*statusFlag && !*ensureFlag {
		log.Fatal("ERROR: -json requires -status or -ensure")
	}
	if *statusFlag {
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "status" && f.Name != "json" {
				log.Fatal("ERROR: -status can only be combined with -json")
			}
		})
		if flag.NArg() != 0 {
			log.Fatal("ERROR: -status does not take positional arguments")
		}
	}
	if *exportCAFlag {
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "export-ca" && f.Name != "cert-file" {
				log.Fatal("ERROR: -export-ca can only be combined with -cert-file")
			}
		})
		if flag.NArg() != 0 {
			log.Fatal("ERROR: -export-ca does not take positional arguments")
		}
	}
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "days" && (*daysFlag < 1 || *daysFlag > maxLeafDays) {
			log.Fatalf("ERROR: -days must be between 1 and %d", maxLeafDays)
		}
	})
	if *ensureFlag && (*carootFlag || *helpFlag || *versionFlag) {
		log.Fatal("ERROR: -ensure is a certificate issuance option")
	}
	if *helpFlag {
		fmt.Print(shortUsage)
		fmt.Print(advancedUsage)
		return
	}
	if *versionFlag {
		if Version != "" {
			fmt.Println(Version)
			return
		}
		if buildInfo, ok := debug.ReadBuildInfo(); ok {
			fmt.Println(buildInfo.Main.Version)
			return
		}
		fmt.Println("(unknown)")
		return
	}
	if *carootFlag {
		if *installFlag || *uninstallFlag {
			log.Fatalln("ERROR: you can't set -[un]install and -CAROOT at the same time")
		}
		caroot := getCAROOT()
		if caroot == "" {
			log.Fatal("ERROR: failed to find the default CA location, set CAROOT")
		}
		fmt.Println(caroot)
		return
	}
	if *installFlag && *uninstallFlag {
		log.Fatalln("ERROR: you can't set -install and -uninstall at the same time")
	}
	if *csrFlag != "" && (*pkcs12Flag || *ecdsaFlag || *clientFlag || *keyFileFlag != "" || *p12FileFlag != "" || *uninstallFlag) {
		log.Fatalln("ERROR: can only combine -csr with -install, -cert-file and -days")
	}
	if *csrFlag != "" && flag.NArg() != 0 {
		log.Fatalln("ERROR: can't specify extra arguments when using -csr")
	}
	err := (&mkcert{
		installMode: *installFlag, uninstallMode: *uninstallFlag, csrPath: *csrFlag,
		statusMode: *statusFlag, jsonOutput: *jsonFlag,
		ensureMode: *ensureFlag, exportMode: *exportCAFlag, days: *daysFlag,
		pkcs12: *pkcs12Flag, ecdsa: *ecdsaFlag, client: *clientFlag,
		certFile: *certFileFlag, keyFile: *keyFileFlag, p12File: *p12FileFlag,
	}).run(flag.Args())
	if err != nil {
		log.Printf("ERROR: %s", err)
		os.Exit(1)
	}
}

const rootName = "rootCA.pem"
const rootKeyName = "rootCA-key.pem"
const caLockName = ".mkcert-ca.lock"

type mkcert struct {
	installMode, uninstallMode bool
	statusMode, jsonOutput     bool
	ensureMode, exportMode     bool
	days                       int
	pkcs12, ecdsa, client      bool
	keyFile, certFile, p12File string
	csrPath                    string

	CAROOT string
	caCert *x509.Certificate
}

func (m *mkcert) run(args []string) error {
	return m.runTo(args, os.Stdout)
}

func (m *mkcert) runTo(args []string, stdout io.Writer) error {
	signing := len(args) > 0 || m.csrPath != ""
	if m.ensureMode && (len(args) == 0 || m.csrPath != "" || m.pkcs12 || m.p12File != "" || m.uninstallMode) {
		return fmt.Errorf("-ensure requires names and separate certificate and key PEM files")
	}
	if m.days != 0 && (!signing || m.uninstallMode || m.days < 0 || m.days > maxLeafDays) {
		return fmt.Errorf("-days requires certificate issuance and must be between 1 and %d", maxLeafDays)
	}
	if !signing && !m.installMode && !m.uninstallMode && !m.statusMode && !m.exportMode {
		flag.Usage()
		return nil
	}
	m.CAROOT = getCAROOT()
	if m.CAROOT == "" {
		return fmt.Errorf("failed to find the default CA location, set CAROOT")
	}
	if m.exportMode {
		return m.exportCA(stdout)
	}
	selection, err := parseTrustStores(os.Getenv("TRUST_STORES"))
	if err != nil {
		return err
	}
	if m.statusMode {
		return m.status(stdout, selection, m.jsonOutput)
	}

	if m.uninstallMode {
		found, err := m.loadPublicCA(false)
		if err != nil {
			return err
		}
		if found {
			return m.reportTrust(selection, uninstallTrust)
		}
		log.Print("No local CA certificate found; no trust stores changed.")
		return nil
	}

	var tpl *x509.Certificate
	var hosts []string
	var out certificateOutput
	if signing {
		var err error
		if m.csrPath != "" {
			tpl, hosts, err = readCSR(m.csrPath)
		} else {
			tpl, hosts, err = m.leafTemplate(args)
		}
		if err != nil {
			return err
		}
		out, err = m.planCertificateOutput(hosts)
		if err != nil {
			return err
		}
	}
	if m.ensureMode {
		if out.format != formatPEMPair {
			return fmt.Errorf("-ensure requires separate certificate and key PEM files")
		}
		return m.ensureCertificate(tpl, hosts, out, selection, stdout)
	}
	if !signing {
		if _, err := m.loadPublicCA(true); err != nil {
			return err
		}
		return m.prepareTrust(selection)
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

func binaryExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

var sudoWarningOnce sync.Once

func commandWithSudo(cmd ...string) *exec.Cmd {
	if u, err := user.Current(); err == nil && u.Uid == "0" {
		return exec.Command(cmd[0], cmd[1:]...)
	}
	if !binaryExists("sudo") {
		sudoWarningOnce.Do(func() {
			log.Println(`Warning: "sudo" is not available, and mkcert is not running as root. The (un)install operation might fail. ⚠️`)
		})
		return exec.Command(cmd[0], cmd[1:]...)
	}
	return exec.Command("sudo", append([]string{"--prompt=Sudo password:", "--"}, cmd...)...)
}
