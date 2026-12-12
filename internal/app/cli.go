package app

import (
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"filippo.io/mkcert/internal/certificate"
)

type commandAction uint8

const (
	commandUsage commandAction = iota
	commandHelp
	commandVersion
	commandCAROOT
	commandTrustCA
	commandUntrustCA
	commandRotationPrepare
	commandRotationStatus
	commandRotationActivate
	commandRotationRollback
	commandRotationRetire
	commandRotationMigrate
	commandVerifyTLS
	commandVerifyProject
	commandCheckProjectReady
	commandExportCA
	commandPlan
	commandProjectApply
	commandProjectPlan
	commandProjectCheck
	commandProjectDeploy
	commandStatus
	commandDiagnose
	commandProjectDiagnose
	commandRepairTrust
	commandUninstall
	commandInstall
	commandEnsure
	commandIssue
)

type cliCommand struct {
	completion   string
	buildVersion string
	mkcert
	managed *managedCommand
	args    []string
	action  commandAction

	help, version, caroot     bool
	statusMode, diagnoseMode  bool
	exportMode, projectCheck  bool
	ensureMode, uninstallMode bool
	rotation                  string
}

func parseCommand(args []string, stderr io.Writer) (*cliCommand, error) {
	command := &cliCommand{}
	if len(args) > 0 && args[0] == "completion" {
		if len(args) == 1 {
			command.completion = "--help"
			return command, nil
		}
		if len(args) != 2 || !slices.Contains(shells, args[1]) && !isHelpFlag(args[1]) {
			return command, fmt.Errorf("expected one shell: %s", strings.Join(shells, ", "))
		}
		command.completion = args[1]
		return command, nil
	}
	if len(args) != 0 && args[0] == "managed" {
		managed, err := parseManagedCommand(args[1:], stderr)
		if managed == nil {
			return nil, err
		}
		command.managed = managed
		return command, err
	}
	flags := command.flags(stderr)
	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	command.args = flags.Args()
	supplied := make(map[string]bool, flags.NFlag())
	flags.Visit(func(f *flag.Flag) { supplied[f.Name] = true })
	return command, command.validate(supplied)
}

func (command *cliCommand) flags(stderr io.Writer) *flag.FlagSet {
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
	flags.BoolVar(&command.diagnoseLive, "live", false, "")
	flags.BoolVar(&command.jsonOutput, "json", false, "")
	flags.BoolVar(&command.ensureMode, "ensure", false, "")
	flags.BoolVar(&command.planMode, "plan", false, "")
	flags.StringVar(&command.configFile, "config", "", "")
	flags.BoolVar(&command.projectCheck, "check", false, "")
	flags.StringVar(&command.deployMode, "deploy-project", "", "")
	flags.Func("entry", "", func(id string) error {
		command.projectEntries = append(command.projectEntries, id)
		return nil
	})
	flags.BoolVar(&command.exportMode, "export-ca", false, "")
	flags.BoolVar(&command.exportOverlap, "overlap", false, "")
	flags.StringVar(&command.verifyTLSAddress, "verify-tls", "", "")
	flags.BoolVar(&command.verifyProject, "verify-project", false, "")
	flags.BoolVar(&command.checkProjectReady, "check-project-ready", false, "")
	flags.BoolVar(&command.verifyMTLS, "mtls", false, "")
	flags.BoolVar(&command.requireClientCert, "require-client-cert", false, "")
	flags.BoolVar(&command.requireProjectReady, "require-project-ready", false, "")
	flags.BoolVar(&command.verifyWait, "wait", false, "")
	flags.StringVar(&command.verifyCABundle, "ca-bundle", "", "")
	flags.DurationVar(&command.verifyTLSTimeout, "timeout", 5*time.Second, "")
	flags.StringVar(&command.publicTrustFile, "trust-ca", "", "")
	flags.StringVar(&command.publicUntrust, "untrust-ca", "", "")
	flags.StringVar(&command.expectedSHA256, "sha256", "", "")
	flags.StringVar(&command.rotation, "rotate-ca", "", "")
	flags.BoolVar(&command.checkRotationTrust, "check-trust", false, "")
	flags.StringVar(&command.nextCAROOT, "next-caroot", "", "")
	flags.IntVar(&command.days, "days", 0, "")
	return flags
}

func (c *cliCommand) validate(supplied map[string]bool) error {
	if supplied["require-project-ready"] && c.rotation != "retire" {
		return fmt.Errorf("-require-project-ready requires -rotate-ca retire with -config FILE")
	}
	if supplied["require-client-cert"] {
		if !c.requireClientCert || !c.verifyMTLS {
			return fmt.Errorf("-require-client-cert requires -mtls")
		}
		if !c.verifyProject && !c.checkProjectReady && c.rotation != "retire" {
			return fmt.Errorf("-require-client-cert requires project TLS verification")
		}
	}
	if supplied["check-project-ready"] {
		c.action = commandCheckProjectReady
		return c.validateProjectReadiness(supplied)
	}
	if supplied["deploy-project"] {
		c.action = commandProjectDeploy
		if !slices.Contains([]string{"plan", "apply", "recover"}, c.deployMode) {
			return fmt.Errorf("-deploy-project requires plan, apply, or recover")
		}
		if c.configFile == "" || len(c.args) != 0 || c.verifyTLSTimeout <= 0 {
			return fmt.Errorf("-deploy-project requires -config FILE and a positive -timeout, with no positional arguments")
		}
		for name := range supplied {
			switch name {
			case "deploy-project", "config", "timeout", "json":
			default:
				return fmt.Errorf("-deploy-project does not accept -%s", name)
			}
		}
		return nil
	}
	if supplied["verify-project"] {
		c.action = commandVerifyProject
		return c.validateProjectVerification(supplied)
	}
	if supplied["ca-bundle"] {
		return fmt.Errorf("-ca-bundle requires -verify-project")
	}
	if supplied["wait"] {
		return fmt.Errorf("-wait requires -verify-project")
	}
	if supplied["mtls"] && !supplied["rotate-ca"] {
		return fmt.Errorf("-mtls requires -verify-project or -rotate-ca retire with -config FILE")
	}
	projectDiagnosis := c.diagnoseMode && supplied["config"]
	if supplied["verify-tls"] || (supplied["timeout"] && !supplied["rotate-ca"] && !projectDiagnosis) {
		c.action = commandVerifyTLS
		return c.validateTLSVerification(supplied)
	}
	if c.exportMode || supplied["overlap"] {
		c.action = commandExportCA
		return c.validateCAExport(supplied)
	}
	if supplied["trust-ca"] || supplied["untrust-ca"] || supplied["rotate-ca"] || supplied["sha256"] || supplied["next-caroot"] || supplied["check-trust"] {
		return c.validateCACommand(supplied)
	}
	if projectDiagnosis {
		c.action = commandProjectDiagnose
		return c.validateProjectDiagnosis(supplied)
	}
	if supplied["live"] {
		return fmt.Errorf("-live requires -diagnose -config FILE")
	}
	if !supplied["config"] && (supplied["check"] || supplied["entry"]) {
		return fmt.Errorf("-check and -entry require -config")
	}
	if c.jsonOutput && !c.statusMode && !c.ensureMode && !c.diagnoseMode && !c.planMode && c.configFile == "" {
		return fmt.Errorf("-json requires -status or -ensure")
	}
	for _, mode := range []struct {
		selected bool
		name     string
		action   commandAction
	}{
		{c.statusMode, "status", commandStatus},
		{c.diagnoseMode, "diagnose", commandDiagnose},
	} {
		if !mode.selected {
			continue
		}
		for name := range supplied {
			if name != mode.name && name != "json" {
				return fmt.Errorf("-%s can only be combined with -json", mode.name)
			}
		}
		if len(c.args) > 0 {
			return fmt.Errorf("-%s does not take positional arguments", mode.name)
		}
		c.action = mode.action
		return nil
	}
	if supplied["days"] && (c.days < 1 || c.days > certificate.MaxLeafDays) {
		return fmt.Errorf("-days must be between 1 and %d", certificate.MaxLeafDays)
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
		switch {
		case c.planMode:
			c.action = commandProjectPlan
		case c.projectCheck:
			c.action = commandProjectCheck
		default:
			c.action = commandProjectApply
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
		c.action = commandPlan
		return c.validateIssuance()
	}
	if c.repairMacTrust {
		for name := range supplied {
			if name != "install" && name != "repair-macos-trust" {
				return fmt.Errorf("-repair-macos-trust can only be combined with -install")
			}
		}
		if !c.installMode || len(c.args) != 0 || c.csrPath != "" {
			return fmt.Errorf("-repair-macos-trust requires -install without issuance arguments")
		}
		if runtime.GOOS != "darwin" {
			return fmt.Errorf("-repair-macos-trust is available only on macOS")
		}
		c.action = commandRepairTrust
		return nil
	}
	if c.ensureMode && (c.caroot || c.help || c.version) {
		return fmt.Errorf("-ensure is a certificate issuance option")
	}
	if c.help {
		c.action = commandHelp
		return nil
	}
	if c.version {
		c.action = commandVersion
		return nil
	}
	if c.caroot {
		if c.installMode || c.uninstallMode {
			return fmt.Errorf("you can't set -[un]install and -CAROOT at the same time")
		}
		c.action = commandCAROOT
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
	switch {
	case c.uninstallMode:
		c.action = commandUninstall
	case c.ensureMode:
		c.action = commandEnsure
	case len(c.args) > 0 || c.csrPath != "":
		c.action = commandIssue
	case c.installMode:
		c.action = commandInstall
	}
	return c.validateIssuance()
}

func (c *cliCommand) validateProjectReadiness(supplied map[string]bool) error {
	if !c.checkProjectReady || c.configFile == "" || c.verifyTLSTimeout <= 0 || len(c.args) != 0 {
		return fmt.Errorf("-check-project-ready requires -config FILE and a positive -timeout, with no positional arguments")
	}
	for name := range supplied {
		switch name {
		case "check-project-ready", "config", "timeout", "json", "mtls", "require-client-cert", "ca-bundle", "sha256":
		default:
			return fmt.Errorf("-check-project-ready does not accept -%s", name)
		}
	}
	if supplied["ca-bundle"] || supplied["sha256"] {
		if c.verifyCABundle == "" || c.expectedSHA256 == "" {
			return fmt.Errorf("-ca-bundle and -sha256 are required together")
		}
		if _, err := parseFingerprint(c.expectedSHA256); err != nil {
			return err
		}
	}
	return nil
}

func (c *cliCommand) validateIssuance() error {
	if c.ensureMode && (len(c.args) == 0 || c.csrPath != "" || c.pkcs12 || c.p12File != "" || c.uninstallMode) {
		return fmt.Errorf("-ensure requires names and separate certificate and key PEM files")
	}
	if c.planMode && (len(c.args) == 0 || c.csrPath != "" || c.pkcs12 || c.p12File != "") {
		return fmt.Errorf("-plan requires names and separate certificate and key PEM files")
	}
	if c.days != 0 && (len(c.args) == 0 && c.csrPath == "" || c.uninstallMode || c.days < 0 || c.days > certificate.MaxLeafDays) {
		return fmt.Errorf("-days requires certificate issuance and must be between 1 and %d", certificate.MaxLeafDays)
	}
	return nil
}

func (c *cliCommand) validateProjectDiagnosis(supplied map[string]bool) error {
	if c.configFile == "" {
		return fmt.Errorf("-config requires a project file")
	}
	if len(c.args) != 0 {
		return fmt.Errorf("-diagnose -config does not take positional arguments")
	}
	for name := range supplied {
		switch name {
		case "diagnose", "config", "entry", "json", "live", "timeout":
		default:
			return fmt.Errorf("-%s cannot be combined with -diagnose -config", name)
		}
	}
	if supplied["timeout"] && !c.diagnoseLive {
		return fmt.Errorf("-timeout requires -live with -diagnose -config")
	}
	if c.verifyTLSTimeout <= 0 {
		return fmt.Errorf("-timeout must be positive")
	}
	return nil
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
		case "verify-project", "config", "entry", "timeout", "json", "ca-bundle", "sha256", "mtls", "require-client-cert", "wait":
		default:
			return fmt.Errorf("-%s cannot be combined with -verify-project", name)
		}
	}
	if supplied["ca-bundle"] || supplied["sha256"] {
		if c.verifyCABundle == "" || c.expectedSHA256 == "" {
			return fmt.Errorf("-verify-project requires -ca-bundle FILE and -sha256 FINGERPRINT together")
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
	if supplied["check-trust"] && c.rotation != "status" {
		return fmt.Errorf("-check-trust requires -rotate-ca status")
	}
	if len(c.args) != 0 {
		return fmt.Errorf("CA management commands do not take positional arguments")
	}
	var allowed []string
	switch {
	case supplied["trust-ca"] && c.publicTrustFile != "" && c.expectedSHA256 != "":
		c.action = commandTrustCA
		allowed = []string{"trust-ca", "sha256", "plan", "json"}
	case supplied["untrust-ca"] && c.publicUntrust != "":
		c.action = commandUntrustCA
		allowed = []string{"untrust-ca", "plan", "json"}
	case supplied["rotate-ca"]:
		allowed = []string{"rotate-ca", "json"}
		switch c.rotation {
		case "prepare":
			c.action = commandRotationPrepare
			allowed = append(allowed, "next-caroot", "ecdsa")
		case "retire":
			c.action = commandRotationRetire
			if c.expectedSHA256 == "" {
				return fmt.Errorf("-rotate-ca retire requires the old CA's -sha256 fingerprint")
			}
			allowed = append(allowed, "sha256", "config", "entry", "timeout", "mtls", "require-client-cert", "require-project-ready")
			if supplied["require-project-ready"] && (!c.requireProjectReady || c.configFile == "" || supplied["entry"]) {
				return fmt.Errorf("-require-project-ready requires -config FILE and checks the whole project without -entry")
			}
			if c.configFile == "" && (supplied["config"] || supplied["entry"] || supplied["timeout"] || supplied["mtls"]) {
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
			c.action = commandRotationStatus
			allowed = append(allowed, "check-trust")
		case "activate":
			c.action = commandRotationActivate
		case "rollback":
			c.action = commandRotationRollback
		case "migrate":
			c.action = commandRotationMigrate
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
	if c.completion != "" {
		return writeCompletion(stdout, c.completion)
	}
	if c.managed != nil {
		return c.managed.run(stdout, runDockerCompose, runDocker)
	}
	switch c.action {
	case commandHelp:
		_, err := fmt.Fprint(stdout, shortUsage, advancedUsage, managedUsage(), completionUsage)
		return err
	case commandVersion:
		version := c.buildVersion
		if version == "" {
			version = "(unknown)"
			if buildInfo, ok := debug.ReadBuildInfo(); ok {
				version = buildInfo.Main.Version
			}
		}
		_, err := fmt.Fprintln(stdout, version)
		return err
	case commandCAROOT:
		issuer, err := resolveActiveCA(getCAROOT())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, issuer.dir)
		return err
	case commandUsage:
		writeUsage(stderr)
		return nil
	default:
		return c.execute(c.action, c.args, stdout)
	}
}

func writeUsage(w io.Writer) {
	fmt.Fprint(w, shortUsage)
	fmt.Fprintln(w, "For more options, run \"mkcert -help\".")
}
