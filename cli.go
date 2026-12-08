package main

import (
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"slices"
	"time"
)

type cliCommand struct {
	mkcert
	args                  []string
	help, version, caroot bool
}

func parseCommand(args []string, stderr io.Writer) (*cliCommand, error) {
	command := &cliCommand{}
	flags := flag.NewFlagSet("mkcert", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { writeUsage(stderr) }
	flags.BoolVar(&command.installMode, "install", false, "")
	flags.BoolVar(&command.repairMacTrust, "repair-macos-trust", false, "")
	flags.BoolVar(&command.uninstallMode, "uninstall", false, "")
	flags.BoolVar(&command.pkcs12, "pkcs12", false, "")
	flags.BoolVar(&command.ecdsa, "ecdsa", false, "")
	flags.BoolVar(&command.client, "client", false, "")
	flags.BoolVar(&command.help, "help", false, "")
	flags.BoolVar(&command.caroot, "CAROOT", false, "")
	flags.StringVar(&command.csrPath, "csr", "", "")
	flags.StringVar(&command.certFile, "cert-file", "", "")
	flags.StringVar(&command.keyFile, "key-file", "", "")
	flags.StringVar(&command.p12File, "p12-file", "", "")
	flags.BoolVar(&command.version, "version", false, "")
	flags.BoolVar(&command.statusMode, "status", false, "")
	flags.BoolVar(&command.diagnoseMode, "diagnose", false, "")
	flags.BoolVar(&command.jsonOutput, "json", false, "")
	flags.BoolVar(&command.ensureMode, "ensure", false, "")
	flags.BoolVar(&command.planMode, "plan", false, "")
	flags.StringVar(&command.configFile, "config", "", "")
	flags.BoolVar(&command.projectCheck, "check", false, "")
	flags.Func("entry", "", func(id string) error {
		command.projectEntries = append(command.projectEntries, id)
		return nil
	})
	flags.BoolVar(&command.exportMode, "export-ca", false, "")
	flags.BoolVar(&command.exportOverlap, "overlap", false, "")
	flags.StringVar(&command.verifyTLSAddress, "verify-tls", "", "")
	flags.BoolVar(&command.verifyProject, "verify-project", false, "")
	flags.DurationVar(&command.verifyTLSTimeout, "timeout", 5*time.Second, "")
	flags.StringVar(&command.publicTrustFile, "trust-ca", "", "")
	flags.StringVar(&command.publicUntrust, "untrust-ca", "", "")
	flags.StringVar(&command.expectedSHA256, "sha256", "", "")
	flags.StringVar(&command.rotateAction, "rotate-ca", "", "")
	flags.BoolVar(&command.checkRotationTrust, "check-trust", false, "")
	flags.StringVar(&command.nextCAROOT, "next-caroot", "", "")
	flags.IntVar(&command.days, "days", 0, "")
	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	command.args = flags.Args()
	supplied := make(map[string]bool, flags.NFlag())
	flags.Visit(func(f *flag.Flag) { supplied[f.Name] = true })
	return command, command.validate(supplied)
}

func (c *cliCommand) validate(supplied map[string]bool) error {
	if supplied["verify-project"] {
		return c.validateProjectVerification(supplied)
	}
	if supplied["verify-tls"] || (supplied["timeout"] && !supplied["rotate-ca"]) {
		return c.validateTLSVerification(supplied)
	}
	if c.exportMode || supplied["overlap"] {
		return c.validateCAExport(supplied)
	}
	if supplied["trust-ca"] || supplied["untrust-ca"] || supplied["rotate-ca"] || supplied["sha256"] || supplied["next-caroot"] || supplied["check-trust"] {
		return c.validateCACommand(supplied)
	}
	if !supplied["config"] && (supplied["check"] || supplied["entry"]) {
		return fmt.Errorf("-check and -entry require -config")
	}
	if c.jsonOutput && !c.statusMode && !c.ensureMode && !c.diagnoseMode && !c.planMode && c.configFile == "" {
		return fmt.Errorf("-json requires -status or -ensure")
	}
	for _, mode := range []struct {
		selected  bool
		name      string
		companion string
	}{
		{c.statusMode, "status", "json"},
		{c.diagnoseMode, "diagnose", "json"},
	} {
		if !mode.selected {
			continue
		}
		for name := range supplied {
			if name != mode.name && name != mode.companion {
				return fmt.Errorf("-%s can only be combined with -%s", mode.name, mode.companion)
			}
		}
		if len(c.args) > 0 {
			return fmt.Errorf("-%s does not take positional arguments", mode.name)
		}
	}
	if supplied["days"] && (c.days < 1 || c.days > maxLeafDays) {
		return fmt.Errorf("-days must be between 1 and %d", maxLeafDays)
	}
	if supplied["config"] {
		if c.configFile == "" {
			return fmt.Errorf("-config requires a project file")
		}
		if c.projectCheck && c.planMode {
			return fmt.Errorf("-check and -plan are mutually exclusive")
		}
		for name := range supplied {
			switch name {
			case "config", "plan", "check", "entry", "json":
			default:
				return fmt.Errorf("-config only accepts -plan, -check, -entry and -json")
			}
		}
		if len(c.args) != 0 {
			return fmt.Errorf("-config does not take positional arguments")
		}
		return nil
	}
	if c.planMode {
		for name := range supplied {
			switch name {
			case "plan", "json", "ecdsa", "client", "days", "cert-file", "key-file":
			default:
				return fmt.Errorf("-plan only accepts separate PEM certificate options")
			}
		}
		return c.validateIssuance(c.args)
	}
	if c.repairMacTrust {
		for name := range supplied {
			if name != "install" && name != "repair-macos-trust" {
				return fmt.Errorf("-repair-macos-trust can only be combined with -install")
			}
		}
		return c.validateMacRepair(c.args)
	}
	if c.ensureMode && (c.caroot || c.help || c.version) {
		return fmt.Errorf("-ensure is a certificate issuance option")
	}
	if c.help || c.version {
		return nil
	}
	if c.caroot {
		if c.installMode || c.uninstallMode {
			return fmt.Errorf("you can't set -[un]install and -CAROOT at the same time")
		}
		return nil
	}
	if c.installMode && c.uninstallMode {
		return fmt.Errorf("you can't set -install and -uninstall at the same time")
	}
	if c.csrPath != "" {
		if c.pkcs12 || c.ecdsa || c.client || c.keyFile != "" || c.p12File != "" || c.uninstallMode {
			return fmt.Errorf("can only combine -csr with -install, -cert-file and -days")
		}
		if len(c.args) > 0 {
			return fmt.Errorf("can't specify extra arguments when using -csr")
		}
	}
	return c.validateIssuance(c.args)
}

func (c *cliCommand) validateTLSVerification(supplied map[string]bool) error {
	if c.verifyTLSAddress == "" {
		return fmt.Errorf("-verify-tls requires a host:port")
	}
	if c.verifyTLSTimeout <= 0 {
		return fmt.Errorf("-timeout must be positive")
	}
	if len(c.args) != 0 {
		return fmt.Errorf("-verify-tls does not take positional arguments")
	}
	for name := range supplied {
		switch name {
		case "verify-tls", "timeout", "config", "entry", "json":
		default:
			return fmt.Errorf("-%s cannot be combined with -verify-tls", name)
		}
	}
	if supplied["config"] || supplied["entry"] {
		if c.configFile == "" || len(c.projectEntries) != 1 || c.projectEntries[0] == "" {
			return fmt.Errorf("-verify-tls requires -config FILE and one -entry ID to compare the project certificate")
		}
	}
	return nil
}

func (c *cliCommand) validateProjectVerification(supplied map[string]bool) error {
	if !c.verifyProject || c.configFile == "" {
		return fmt.Errorf("-verify-project requires -config FILE")
	}
	if c.verifyTLSTimeout <= 0 {
		return fmt.Errorf("-timeout must be positive")
	}
	if len(c.args) != 0 {
		return fmt.Errorf("-verify-project does not take positional arguments")
	}
	for _, id := range c.projectEntries {
		if id == "" {
			return fmt.Errorf("-entry requires an entry ID")
		}
	}
	for name := range supplied {
		switch name {
		case "verify-project", "config", "entry", "timeout", "json":
		default:
			return fmt.Errorf("-%s cannot be combined with -verify-project", name)
		}
	}
	return nil
}

func (c *cliCommand) validateCAExport(supplied map[string]bool) error {
	if !c.exportMode {
		return fmt.Errorf("-overlap requires -export-ca")
	}
	if len(c.args) != 0 {
		return fmt.Errorf("-export-ca does not take positional arguments")
	}
	for name := range supplied {
		switch name {
		case "export-ca", "cert-file", "overlap", "json":
		default:
			return fmt.Errorf("-export-ca only accepts -cert-file, -overlap and -json")
		}
	}
	return nil
}

func (c *cliCommand) validateCACommand(supplied map[string]bool) error {
	if supplied["check-trust"] && c.rotateAction != "status" {
		return fmt.Errorf("-check-trust requires -rotate-ca status")
	}
	if len(c.args) != 0 {
		return fmt.Errorf("CA management commands do not take positional arguments")
	}
	var allowed []string
	switch {
	case supplied["trust-ca"] && c.publicTrustFile != "" && c.expectedSHA256 != "":
		allowed = []string{"trust-ca", "sha256", "plan", "json"}
	case supplied["untrust-ca"] && c.publicUntrust != "":
		allowed = []string{"untrust-ca", "plan", "json"}
	case supplied["rotate-ca"]:
		allowed = []string{"rotate-ca", "json"}
		switch c.rotateAction {
		case "prepare":
			allowed = append(allowed, "next-caroot", "ecdsa")
		case "retire":
			if c.expectedSHA256 == "" {
				return fmt.Errorf("-rotate-ca retire requires the old CA's -sha256 fingerprint")
			}
			allowed = append(allowed, "sha256", "config", "entry", "timeout")
			if c.configFile == "" && (supplied["config"] || supplied["entry"] || supplied["timeout"]) {
				return fmt.Errorf("retirement TLS verification requires -config FILE")
			}
			if c.verifyTLSTimeout <= 0 {
				return fmt.Errorf("-timeout must be positive")
			}
			for _, id := range c.projectEntries {
				if id == "" {
					return fmt.Errorf("-entry requires an entry ID")
				}
			}
		case "status":
			allowed = append(allowed, "check-trust")
		case "activate", "rollback", "migrate":
		default:
			return fmt.Errorf("-rotate-ca requires prepare, status, activate, rollback, retire, or migrate")
		}
	default:
		return fmt.Errorf("use -trust-ca FILE with -sha256 FINGERPRINT, -untrust-ca FINGERPRINT, or -rotate-ca ACTION")
	}
	for name := range supplied {
		if !slices.Contains(allowed, name) {
			return fmt.Errorf("-%s cannot be combined with this CA management command", name)
		}
	}
	return nil
}

func (c *cliCommand) run(stdout, stderr io.Writer) error {
	switch {
	case c.help:
		_, err := fmt.Fprint(stdout, shortUsage, advancedUsage)
		return err
	case c.version:
		version := Version
		if version == "" {
			version = "(unknown)"
			if buildInfo, ok := debug.ReadBuildInfo(); ok {
				version = buildInfo.Main.Version
			}
		}
		_, err := fmt.Fprintln(stdout, version)
		return err
	case c.caroot:
		caroot, _, err := activeCAROOT()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, caroot)
		return err
	case !c.hasWork(c.args):
		writeUsage(stderr)
		return nil
	default:
		return c.runTo(c.args, stdout)
	}
}

func writeUsage(w io.Writer) {
	fmt.Fprint(w, shortUsage)
	fmt.Fprintln(w, "For more options, run \"mkcert -help\".")
}
