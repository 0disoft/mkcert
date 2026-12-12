package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"time"

	"filippo.io/mkcert/internal/managed"
)

const managedUsage = `Managed projects (v3):
  mkcert managed upgrade --state DIR --ca ID (--check | --out DIR | --verify | --revert)
  mkcert managed init --state DIR --ca ID [--from-caroot DIR] [--compat-v2]
  mkcert managed migrate-project --ca ID --project ID --config LEGACY --out FILE
  mkcert managed validate --config FILE [--ca ID] [--compose [--timeout DURATION]]
  mkcert managed register --state DIR --ca ID --config FILE [--legacy FILE]
  mkcert managed unregister --state DIR --ca ID --project ID [--confirm-inactive] [--timeout DURATION]
  mkcert managed prune --state DIR --ca ID [--apply] [--timeout DURATION]
  mkcert managed renew --state DIR --ca ID [--project ID | --all [--independent [--rotation]]] (--check | --apply | --resume-ready) [--timeout DURATION] [--parallel N] [--require-external-tls]
  mkcert managed plan --state DIR --ca ID [--project ID] [--operation deploy|retire] [--parallel N] [--require-external-tls]
  mkcert managed apply|resume|rollback --state DIR --ca ID --plan ID [--deployment ID]
  mkcert managed rollback --state DIR --ca ID --plan ID --group ID
  mkcert managed verifier-keygen --out FILE
  mkcert managed challenge --state DIR --ca ID --plan ID --project ID --check ID --out FILE
  mkcert managed attest --challenge FILE --key FILE --out FILE
  mkcert managed submit --state DIR --ca ID --plan ID --proof FILE
  mkcert managed status --state DIR --ca ID [--plan ID]
  mkcert managed prepare-ca|activate-ca|rollback-ca --state DIR --ca ID
  mkcert managed trust --state DIR --ca ID --stores system[,nss,java] [--generation current|next]
  mkcert managed export-ca --state DIR --ca ID --out FILE [--overlap]
  mkcert managed --help
`

var managedID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var operationID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type managedCommand struct {
	deployment                                                    string
	rotation                                                      bool
	compat, verifyUpgrade, revert                                 bool
	action, root, authority, project, config, legacy, source, out string
	operation, planID, stores, generation                         string
	overlap, ecdsa, checkCompose                                  bool
	confirmInactive, apply, renewCheck                            bool
	allProjects, independent, resumeReady                         bool
	requireExternalTLS                                            bool
	timeout                                                       time.Duration
	parallel                                                      int
	group, check, challenge, key, proof                           string
}

func parseManagedCommand(args []string, stderr io.Writer) (*managedCommand, error) {
	if len(args) == 0 || slices.Contains([]string{"-help", "--help", "help", "-h"}, args[0]) {
		return &managedCommand{action: "help"}, nil
	}
	c := &managedCommand{action: args[0]}
	flags := flag.NewFlagSet("mkcert managed "+c.action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprint(stderr, managedUsage) }
	flags.StringVar(&c.root, "state", "", "managed state directory")
	flags.StringVar(&c.authority, "ca", "", "CA ID")
	flags.StringVar(&c.project, "project", "", "project ID")
	flags.StringVar(&c.config, "config", "", "project configuration")
	flags.StringVar(&c.legacy, "legacy", "", "original project for importing PEM pairs")
	flags.StringVar(&c.source, "from-caroot", "", "legacy CA directory")
	flags.StringVar(&c.out, "out", "", "new output file")
	flags.StringVar(&c.operation, "operation", "deploy", "deploy or retire")
	flags.StringVar(&c.deployment, "deployment", "", "v7 deployment ID for a progressive rollout")
	flags.BoolVar(&c.rotation, "rotation", false, "migrate projects after activating a new CA")
	flags.StringVar(&c.planID, "plan", "", "saved plan ID")
	flags.StringVar(&c.stores, "stores", "", "trust stores")
	flags.StringVar(&c.generation, "generation", "current", "current or next")
	flags.BoolVar(&c.overlap, "overlap", false, "include both public roots")
	flags.BoolVar(&c.ecdsa, "ecdsa", false, "create an ECDSA CA")
	flags.BoolVar(&c.checkCompose, "compose", false, "validate resolved Docker Compose services")
	flags.BoolVar(&c.confirmInactive, "confirm-inactive", false, "confirm consumers outside the observed Docker engine have been retired")
	flags.BoolVar(&c.independent, "independent", false, "process independent v3 projects concurrently with renew --all")
	flags.BoolVar(&c.resumeReady, "resume-ready", false, "resume only pending deployments with complete external proofs")
	flags.BoolVar(&c.apply, "apply", false, "apply the requested changes")
	flags.DurationVar(&c.timeout, "timeout", 30*time.Second, "deadline per verification phase")
	flags.IntVar(&c.parallel, "parallel", 2, "maximum concurrent independent checks or deployment groups")
	flags.BoolVar(&c.requireExternalTLS, "require-external-tls", false, "require signed external TLS checks before completing a deployment")
	flags.StringVar(&c.group, "group", "", "deployment group ID")
	flags.BoolVar(&c.compat, "compat-v2", false, "create legacy v2 state")
	flags.BoolVar(&c.verifyUpgrade, "verify", false, "verify migrated state")
	flags.BoolVar(&c.revert, "revert", false, "restore the frozen v2 state before new writes")
	if c.action == "renew" || c.action == "upgrade" {
		flags.BoolVar(&c.renewCheck, "check", false, "report renewal decisions without applying them")
		flags.BoolVar(&c.allProjects, "all", false, "select every registered project")
	} else {
		flags.StringVar(&c.check, "check", "", "external check ID")
	}
	flags.StringVar(&c.challenge, "challenge", "", "external challenge file")
	flags.StringVar(&c.key, "key", "", "external verifier private key file")
	flags.StringVar(&c.proof, "proof", "", "signed external proof file")
	if err := flags.Parse(args[1:]); err != nil {
		return nil, err
	}
	return c, c.validate(flags)
}

func (c managedCommand) validate(flags *flag.FlagSet) error {
	allowed := map[string][]string{
		"init":            {"from-caroot", "ecdsa", "compat-v2"},
		"upgrade":         {"check", "out", "verify", "revert"},
		"migrate-project": {"project", "config", "out"},
		"validate":        {"config", "compose", "timeout"},
		"register":        {"config", "legacy"},
		"unregister":      {"project", "confirm-inactive", "timeout"},
		"prune":           {"apply", "timeout"},
		"renew":           {"project", "all", "independent", "rotation", "resume-ready", "check", "apply", "timeout", "parallel", "require-external-tls"},
		"plan":            {"project", "operation", "timeout", "parallel", "require-external-tls"},
		"apply":           {"plan", "deployment"}, "resume": {"plan", "deployment"}, "rollback": {"plan", "group", "deployment"},
		"verifier-keygen": {"out"}, "attest": {"challenge", "key", "out", "timeout"},
		"challenge": {"plan", "project", "check", "out"}, "submit": {"plan", "proof"},
		"status": {"plan"}, "prepare-ca": {"ecdsa"}, "activate-ca": {}, "rollback-ca": {},
		"trust": {"stores", "generation"}, "export-ca": {"out", "overlap"},
	}
	options, valid := allowed[c.action]
	if !valid || flags.NArg() != 0 {
		return fmt.Errorf("invalid managed command or positional arguments")
	}
	offline := c.action == "verifier-keygen" || c.action == "attest"
	if c.action != "migrate-project" && c.action != "validate" && !offline {
		options = append(options, "state")
		if c.root == "" {
			return fmt.Errorf("--state is required")
		}
	}
	if !offline && c.action != "validate" && !managedID.MatchString(c.authority) {
		return fmt.Errorf("--ca must be a lowercase identifier")
	}
	var err error
	flags.Visit(func(f *flag.Flag) {
		switch {
		case (f.Name != "ca" || offline) && !slices.Contains(options, f.Name):
			err = fmt.Errorf("--%s is unavailable for managed %s", f.Name, c.action)
		case f.Name == "ca" && !managedID.MatchString(c.authority):
			err = fmt.Errorf("--ca must be a lowercase identifier")
		case f.Name == "timeout" && c.resumeReady:
			err = fmt.Errorf("--resume-ready uses the timeout saved in each plan")
		case f.Name == "timeout" && c.action == "validate" && !c.checkCompose:
			err = fmt.Errorf("managed validate --timeout requires --compose")
		case f.Name == "deployment" && (!managedID.MatchString(c.deployment) || c.group != ""):
			err = fmt.Errorf("expected a valid --deployment ID without --group")
		case f.Name == "group" && !managedID.MatchString(c.group):
			err = fmt.Errorf("invalid deploy group ID")
		case f.Name == "project" && c.action == "renew" && c.allProjects:
			err = fmt.Errorf("renew --all cannot be combined with --project")
		}
	})
	if err != nil {
		return err
	}
	switch c.action {
	case "upgrade":
		modes := 0
		for _, mode := range []bool{c.renewCheck, c.out != "", c.verifyUpgrade, c.revert} {
			if mode {
				modes++
			}
		}
		if modes != 1 {
			return fmt.Errorf("upgrade requires exactly one of --check, --out DIR, --verify or --revert")
		}
	case "validate":
		if c.config == "" || c.timeout <= 0 {
			return fmt.Errorf("validate requires --config FILE and a positive timeout")
		}
	case "migrate-project":
		if !managedID.MatchString(c.project) || c.config == "" || c.out == "" {
			return fmt.Errorf("migrate-project requires --project ID, --config FILE and --out FILE")
		}
	case "register":
		if c.config == "" {
			return fmt.Errorf("register requires --config FILE")
		}
	case "unregister":
		if !managedID.MatchString(c.project) || c.timeout <= 0 {
			return fmt.Errorf("unregister requires --project ID and a positive timeout")
		}
	case "prune":
		if c.timeout <= 0 {
			return fmt.Errorf("prune requires a positive timeout")
		}
	case "renew":
		if c.rotation && !c.independent {
			return fmt.Errorf("--rotation requires renew --all --independent")
		}
		if c.independent && !c.allProjects {
			return fmt.Errorf("--independent requires renew --all")
		}
		if c.resumeReady {
			if !c.independent || c.apply || c.renewCheck || c.requireExternalTLS {
				return fmt.Errorf("--resume-ready requires renew --all --independent and uses the saved plan options")
			}
		} else if c.renewCheck == c.apply {
			return fmt.Errorf("renew requires exactly one of --check and --apply")
		}
		if c.requireExternalTLS && !c.apply {
			return fmt.Errorf("renew --require-external-tls requires --apply")
		}
		if c.project != "" && !managedID.MatchString(c.project) {
			return fmt.Errorf("--project must be a lowercase identifier")
		}
		if c.timeout <= 0 || c.parallel < 1 || c.parallel > 4 {
			return fmt.Errorf("renew requires a positive timeout and --parallel between 1 and 4")
		}
	case "plan":
		if (c.operation != "deploy" && c.operation != "retire") || c.timeout <= 0 {
			return fmt.Errorf("plan requires deploy or retire and a positive timeout")
		}
		if c.project != "" && (!managedID.MatchString(c.project) || c.operation == "retire") {
			return fmt.Errorf("--project selects a deploy project; retirement always covers the entire CA")
		}
		if c.parallel < 1 || c.parallel > 4 {
			return fmt.Errorf("--parallel must be between 1 and 4")
		}
		if c.requireExternalTLS && c.operation != "deploy" {
			return fmt.Errorf("--require-external-tls is available only for deployment plans")
		}
	case "apply", "resume", "rollback":
		if !operationID.MatchString(c.planID) {
			return fmt.Errorf("a valid --plan ID is required")
		}
	case "verifier-keygen":
		if c.out == "" {
			return fmt.Errorf("verifier-keygen requires --out FILE")
		}
	case "attest":
		if c.challenge == "" || c.key == "" || c.out == "" || c.timeout <= 0 {
			return fmt.Errorf("attest requires --challenge FILE, --key FILE, --out FILE and a positive timeout")
		}
	case "challenge":
		if !operationID.MatchString(c.planID) || !managedID.MatchString(c.project) || !managedID.MatchString(c.check) || c.out == "" {
			return fmt.Errorf("challenge requires --plan ID, --project ID, --check ID and --out FILE")
		}
	case "submit":
		if !operationID.MatchString(c.planID) || c.proof == "" {
			return fmt.Errorf("submit requires --plan ID and --proof FILE")
		}
	case "status":
		if c.planID != "" && !operationID.MatchString(c.planID) {
			return fmt.Errorf("invalid --plan ID")
		}
	case "trust":
		if c.stores == "" || c.stores == "none" || (c.generation != "current" && c.generation != "next") {
			return fmt.Errorf("trust requires --stores and a current or next generation")
		}
	case "export-ca":
		if c.out == "" {
			return fmt.Errorf("export-ca requires --out FILE")
		}
	}
	return nil
}

type managedReport struct {
	Version     int                   `json:"schema_version"`
	Action      string                `json:"action"`
	CA          string                `json:"ca_id"`
	Project     string                `json:"project_id,omitempty"`
	PlanID      string                `json:"plan_id,omitempty"`
	Phase       string                `json:"phase"`
	Reason      string                `json:"reason_code"`
	Detail      string                `json:"detail,omitempty"`
	State       *managed.Authority    `json:"authority,omitempty"`
	Plan        *managedPlan          `json:"plan,omitempty"`
	TLS         *projectTLSReport     `json:"tls,omitempty"`
	Node        []nodeProbeResult     `json:"node,omitempty"`
	Host        []nodeProbeResult     `json:"host,omitempty"`
	Trust       *publicTrustReport    `json:"trust,omitempty"`
	Projects    []managedProjectProof `json:"project_checks,omitempty"`
	VerifierKey string                `json:"verifier_key,omitempty"`
	Validation  *managedValidation    `json:"validation,omitempty"`
	Prune       *managedPruneReport   `json:"prune,omitempty"`
	Renewal     *managedRenewalReport `json:"renewal,omitempty"`
}

func (c managedCommand) run(out io.Writer, compose, docker composeCommand) error {
	if c.action == "help" {
		_, err := fmt.Fprint(out, managedUsage)
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report := managedReport{Version: 2, Action: c.action, CA: c.authority, Phase: "failed", Reason: "operation_failed"}
	err := c.execute(ctx, compose, docker, &report)
	if errors.Is(err, errProjectNeedsIssuance) {
		if writeErr := writeIssuanceJSON(out, report.public()); writeErr != nil {
			return writeErr
		}
		return err
	}
	if err != nil {
		report.Detail = err.Error()
		if errors.Is(err, errManagedExternalVerificationRequired) {
			report.Reason = "external_verification_required"
		}
	} else {
		report.Reason = "ok"
		if report.Phase == "failed" {
			report.Phase = "complete"
		}
	}
	writeErr := writeIssuanceJSON(out, report.public())
	if writeErr != nil && errors.Is(err, errManagedExternalVerificationRequired) {
		return writeErr
	}
	return errors.Join(err, writeErr)
}

func (c managedCommand) execute(ctx context.Context, compose, docker composeCommand, report *managedReport) error {
	switch c.action {
	case "validate":
		return c.validateProject(ctx, compose, report)
	case "verifier-keygen":
		key, err := generateManagedVerifier(c.out)
		report.VerifierKey = key
		return err
	case "attest":
		return attestManagedChallenge(ctx, c.challenge, c.key, c.out, c.timeout, report)
	}
	if c.action == "migrate-project" {
		report.Project = c.project
		return migrateManagedProject(c.config, c.out, c.authority, c.project)
	}
	store, err := openManagedStore(c.root, c.authority, c.action == "init")
	if err != nil {
		return err
	}
	if docker != nil {
		store.docker = &managedDocker{run: docker}
	}
	if c.action == "upgrade" {
		return store.upgrade(ctx, c, report)
	}
	unlock, err := store.commandLock(ctx, c)
	if err != nil {
		if c.action == "renew" && ctx.Err() == nil {
			// Authority state is replaced atomically. This read-only snapshot
			// can identify a plan held by another process even after a lock timeout.
			if snapshot, readErr := store.load(); readErr == nil {
				report.State = &snapshot
				return errors.Join(err, store.beginRenewalReport(c, snapshot, report))
			}
		}
		return err
	}
	defer unlock()
	state, err := store.load()
	if c.action == "init" && errors.Is(err, os.ErrNotExist) {
		return store.initialize(c.source, c.ecdsa, c.compat, report)
	}
	if err != nil {
		return err
	}
	report.State = &state
	if state.Migration != nil {
		store.ownerDir = state.Migration.Source
	}
	if state.Version == 3 {
		if err := store.checkScope(c, state); err != nil {
			return err
		}
	}
	if state.Project != nil {
		report.Project = state.Project.ID
	}
	switch c.action {
	case "status":
		if c.planID != "" {
			plan, err := store.loadPlan(c.planID)
			if err != nil {
				return err
			}
			report.Plan, report.PlanID, report.Phase = &plan, plan.ID, plan.Phase
		}
		return nil
	case "init":
		return fmt.Errorf("managed CA %q is already initialized", c.authority)
	case "apply", "resume", "rollback":
		if c.group != "" {
			return store.rollbackGroup(ctx, compose, &state, c.planID, c.group, report)
		}
		return store.runPlan(ctx, compose, &state, c.planID, c.action, c.deployment, report)
	case "challenge", "submit":
		return store.handleExternalEvidence(state, c, report)
	case "export-ca":
		return store.exportRoots(state, c.out, c.overlap)
	case "unregister":
		return store.unregister(ctx, &state, c, report)
	case "prune":
		return store.prune(ctx, state, c.apply, c.timeout, report)
	case "renew":
		return store.renew(ctx, compose, &state, c, report)
	}
	if state.Pending != "" {
		return fmt.Errorf("resolve pending plan %s with managed resume or rollback", state.Pending)
	}
	switch c.action {
	case "register":
		return store.register(ctx, compose, &state, c.config, c.legacy, report)
	case "plan":
		return store.plan(ctx, compose, state, c.operation, c.project, c.timeout, c.parallel, c.requireExternalTLS, report)
	case "prepare-ca":
		return store.prepareCA(&state, c.ecdsa)
	case "activate-ca":
		return store.activateCA(&state)
	case "rollback-ca":
		return store.rollbackCA(&state)
	case "trust":
		return store.trustCA(&state, c.generation, c.stores, report)
	}
	return fmt.Errorf("invalid managed action")
}
