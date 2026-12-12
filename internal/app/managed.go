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
	"strings"
	"time"

	"filippo.io/mkcert/internal/consumer"
	"filippo.io/mkcert/internal/managed"
)

var managedID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var operationID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type managedCommand struct {
	resumeRotation                                                bool
	confirmRetire                                                 string
	outstanding                                                   bool
	proofDir, challengeDir, outDir                                string
	persist, follow, dryRun                                       bool
	limit                                                         int
	since                                                         time.Duration
	status, cursor                                                string
	verb, preset, directory, certificateID                        string
	names                                                         []string
	noContext, usedContext, watchResolve                          bool
	live, once                                                    bool
	interval, approvalTimeout                                     time.Duration
	events                                                        string
	format                                                        string
	history                                                       bool
	keepGenerations                                               int
	olderThan                                                     time.Duration
	helpFor                                                       string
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
	if len(args) == 0 || args[0] == "help" || isHelpFlag(args[0]) {
		return &managedCommand{action: "help"}, nil
	}
	c := &managedCommand{action: args[0]}
	if _, ok := lookupManaged(c.action); !ok {
		return c, fmt.Errorf("unknown managed command %q\n%s", c.action, managedUsage())
	}
	if (c.action == "context" || c.action == "service") && len(args) > 1 && !strings.HasPrefix(args[1], "-") {
		c.verb = args[1]
		args = args[1:]
	}
	flags := c.flags(stderr)
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return &managedCommand{action: "help", helpFor: c.action}, nil
		}
		fmt.Fprint(stderr, managedHelp(c.action))
		return nil, err
	}
	if err := c.applyContext(flags); err != nil {
		return c, err
	}
	if err := c.validate(flags); err != nil {
		return c, fmt.Errorf("%w\n%s", err, managedHelp(c.action))
	}
	if c.usedContext {
		fmt.Fprintf(stderr, "managed %s: state=%q ca=%q project=%q\n", c.action, c.root, c.authority, c.project)
	}
	return c, nil
}

func (c *managedCommand) flags(stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet("mkcert managed "+c.action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {}
	flags.BoolVar(&c.resumeRotation, "resume", false, "continue the saved CA rotation")
	flags.StringVar(&c.confirmRetire, "confirm-retire", "", "confirm old CA retirement with the rotation ID")
	flags.BoolVar(&c.outstanding, "outstanding", false, "export only checks still needed by the approval policy")
	flags.StringVar(&c.proofDir, "proof-dir", "", "directory of signed JSON proofs")
	flags.StringVar(&c.challengeDir, "challenge-dir", "", "directory of JSON challenges")
	flags.StringVar(&c.outDir, "out-dir", "", "batch output directory")
	flags.BoolVar(&c.persist, "persist", false, "save checkpoints and replayable events")
	flags.BoolVar(&c.follow, "follow", false, "wait for new events after replay")
	flags.BoolVar(&c.dryRun, "dry-run", false, "preview the user service without installing it")
	flags.BoolVar(&c.noContext, "no-context", false, "ignore saved state, CA and project")
	flags.StringVar(&c.preset, "preset", "file", "file, compose, mtls or multi")
	flags.Func("name", "certificate name (repeatable, default localhost)", func(name string) error { c.names = append(c.names, name); return nil })
	flags.StringVar(&c.directory, "directory", "", "file deployment directory")
	flags.StringVar(&c.certificateID, "certificate", "", "certificate ID")
	flags.BoolVar(&c.watchResolve, "watch", false, "stream changes as JSON lines")
	flags.BoolVar(&c.live, "live", false, "check active TLS endpoints, file generations and Compose state")
	flags.BoolVar(&c.once, "once", false, "run one watch pass and exit")
	if c.action == "resolve" {
		flags.DurationVar(&c.interval, "interval", time.Second, "watch polling interval (at least 100ms)")
	} else {
		flags.DurationVar(&c.interval, "interval", 5*time.Minute, "maximum interval between project checks (at least 1s)")
	}
	flags.DurationVar(&c.approvalTimeout, "approval-timeout", 24*time.Hour, "flag external approvals inactive for this long")
	flags.StringVar(&c.events, "events", "jsonl", "watch event format")
	flags.StringVar(&c.format, "format", "json", "output format: json, table or summary")
	flags.StringVar(&c.root, "state", "", "managed state directory")
	flags.StringVar(&c.authority, "ca", "", "CA ID")
	flags.StringVar(&c.project, "project", "", "project ID")
	flags.StringVar(&c.config, "config", "", "project configuration")
	flags.StringVar(&c.legacy, "legacy", "", "original project for importing PEM pairs")
	flags.StringVar(&c.source, "from-caroot", "", "legacy CA directory")
	flags.StringVar(&c.out, "out", "", "new output file")
	if c.action == "diff" {
		flags.StringVar(&c.operation, "operation", "deploy", "deploy, resume or rollback")
	} else if c.action == "history" {
		flags.StringVar(&c.operation, "operation", "", "plan kind or latest execution action")
	} else {
		flags.StringVar(&c.operation, "operation", "deploy", "deploy or retire")
	}
	flags.IntVar(&c.limit, "limit", 0, "maximum plans to return (1-1000)")
	flags.StringVar(&c.status, "status", "", "plan phase or latest execution result")
	flags.StringVar(&c.cursor, "cursor", "", "next_cursor from the preceding page")
	flags.Func("since", "maximum age of latest run or creation, e.g. 30d", func(v string) error { d, err := historyAge(v); c.since = d; return err })
	flags.StringVar(&c.deployment, "deployment", "", "deployment ID for a manual progressive rollout")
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
	flags.BoolVar(&c.history, "history", false, "select only v3 snapshot and plan history")
	flags.IntVar(&c.keepGenerations, "keep-generations", 0, "select history and keep the newest N records per project and kind")
	flags.Func("older-than", "select history older than a positive duration, e.g. 90d or 24h", func(value string) error {
		d, err := historyAge(value)
		if err == nil {
			c.olderThan = d
		}
		return err
	})
	flags.BoolVar(&c.apply, "apply", false, "apply the requested changes")
	flags.DurationVar(&c.timeout, "timeout", 30*time.Second, "deadline per verification phase")
	flags.IntVar(&c.parallel, "parallel", 2, "maximum concurrent independent checks or deployment groups")
	flags.BoolVar(&c.requireExternalTLS, "require-external-tls", false, "require signed external TLS checks before completing a deployment")
	flags.StringVar(&c.group, "group", "", "deployment group ID")
	flags.BoolVar(&c.compat, "compat-v2", false, "create legacy v2 state")
	flags.BoolVar(&c.verifyUpgrade, "verify", false, "verify migrated state")
	flags.BoolVar(&c.revert, "revert", false, "restore the frozen v2 state before new writes")
	if c.action == "renew" || c.action == "upgrade" || c.action == "doctor" || c.action == "watch" || c.action == "service" {
		flags.BoolVar(&c.renewCheck, "check", false, "report renewal decisions without applying them")
		flags.BoolVar(&c.allProjects, "all", false, "select every registered project")
	} else {
		flags.StringVar(&c.check, "check", "", "external check ID")
	}
	flags.StringVar(&c.challenge, "challenge", "", "external challenge file")
	flags.StringVar(&c.key, "key", "", "external verifier private key file")
	flags.StringVar(&c.proof, "proof", "", "signed external proof file")
	return flags
}

func (c managedCommand) validate(flags *flag.FlagSet) error {
	spec, valid := lookupManaged(c.action)
	if !valid || flags.NArg() != 0 {
		return fmt.Errorf("invalid managed command or positional arguments; run mkcert managed --help")
	}
	options := spec.options()
	for _, name := range strings.Fields(spec.required) {
		if flags.Lookup(name).Value.String() == "" {
			return fmt.Errorf("--%s is required for managed %s", name, c.action)
		}
	}
	var err error
	flags.Visit(func(f *flag.Flag) {
		switch {
		case !slices.Contains(options, f.Name):
			err = fmt.Errorf("--%s is unavailable for managed %s", f.Name, c.action)
		case f.Name == "format" && c.format != "table" && c.format != "summary" && c.format != "json":
			err = fmt.Errorf("--format must be json, table or summary")
		case f.Name == "interval" && c.action == "resolve" && !c.watchResolve:
			err = fmt.Errorf("resolve --interval requires --watch")
		case f.Name == "ca" && !managedID.MatchString(c.authority):
			err = fmt.Errorf("--ca must be a lowercase identifier")
		case f.Name == "timeout" && c.timeout <= 0:
			err = fmt.Errorf("--timeout must be positive")
		case f.Name == "keep-generations" && c.keepGenerations < 1:
			err = fmt.Errorf("--keep-generations must be positive")
		case f.Name == "limit" && (c.limit < 1 || c.limit > 1000):
			err = fmt.Errorf("--limit must be between 1 and 1000")
		case f.Name == "operation" && c.action == "history" && !slices.Contains([]string{"deploy", "retire", "apply", "resume", "rollback"}, c.operation):
			err = fmt.Errorf("invalid history operation")
		case f.Name == "status" && !slices.Contains([]string{"failed", "success", "planned", "staged", "removing", managedAwaitingExternal, "verified", "complete", "reverting", "reverted", "rolled_back"}, c.status):
			err = fmt.Errorf("invalid history status")
		case f.Name == "parallel" && (c.parallel < 1 || c.parallel > 4):
			err = fmt.Errorf("--parallel must be between 1 and 4")
		case f.Name == "plan" && c.planID != "" && !operationID.MatchString(c.planID):
			err = fmt.Errorf("invalid --plan ID")
		case f.Name == "project" && c.project != "" && !managedID.MatchString(c.project):
			err = fmt.Errorf("--project must be a lowercase identifier")
		case f.Name == "check" && c.action == "challenge" && !managedID.MatchString(c.check):
			err = fmt.Errorf("invalid --check ID")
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
	case "rotate":
		if c.apply == c.resumeRotation {
			return fmt.Errorf("rotate requires exactly one of --apply and --resume")
		}
		if c.confirmRetire != "" && (!c.resumeRotation || !operationID.MatchString(c.confirmRetire)) {
			return fmt.Errorf("--confirm-retire requires --resume and a rotation ID")
		}
		flags.Visit(func(f *flag.Flag) {
			if c.resumeRotation && (f.Name == "parallel" || f.Name == "timeout" || f.Name == "ecdsa") {
				err = fmt.Errorf("--resume uses the saved rotation settings")
			}
		})
		return err
	case "challenge":
		if c.outstanding {
			if c.outDir == "" || c.check != "" || c.out != "" {
				return fmt.Errorf("--outstanding requires --out-dir without --check or --out")
			}
		} else if c.project == "" || c.check == "" || c.out == "" || c.outDir != "" {
			return fmt.Errorf("challenge requires --project, --check and --out or --outstanding with --out-dir")
		}
	case "submit":
		if (c.proof == "") == (c.proofDir == "") {
			return fmt.Errorf("choose --proof or --proof-dir")
		}
	case "attest":
		single := c.challenge != "" && c.out != "" && c.challengeDir == "" && c.outDir == ""
		batch := c.challengeDir != "" && c.outDir != "" && c.challenge == "" && c.out == ""
		if !single && !batch {
			return fmt.Errorf("choose --challenge and --out or --challenge-dir and --out-dir")
		}
	case "diff":
		if c.planID != "" {
			if c.operation != "rollback" && c.operation != "resume" || c.project != "" || c.requireExternalTLS {
				return fmt.Errorf("diff --plan requires --operation rollback or resume without --project or --require-external-tls")
			}
		} else if c.operation != "deploy" {
			return fmt.Errorf("recovery diff requires --plan")
		}
	case "context":
		switch c.verb {
		case "set":
			if c.root == "" || c.authority == "" {
				return fmt.Errorf("context set requires --state and --ca")
			}
		case "show", "clear":
			if flags.NFlag() != 0 {
				return fmt.Errorf("context %s takes no flags", c.verb)
			}
		default:
			return fmt.Errorf("expected context set, show or clear")
		}
	case "resolve":
		if c.format != "json" || c.interval < 100*time.Millisecond {
			return fmt.Errorf("resolve requires JSON and an interval of at least 100ms")
		}
	case "service":
		switch c.verb {
		case "install":
			if c.allProjects == (c.project != "") {
				return fmt.Errorf("service install requires --all or --project ID")
			}
		case "status", "uninstall":
			flags.Visit(func(f *flag.Flag) {
				if f.Name != "state" && f.Name != "ca" && f.Name != "no-context" {
					err = fmt.Errorf("--%s requires service install", f.Name)
				}
			})
			return err
		default:
			return fmt.Errorf("expected service install, status or uninstall")
		}
		fallthrough
	case "watch":
		if c.events != "jsonl" || c.interval < time.Second || c.approvalTimeout <= 0 {
			return fmt.Errorf("watch requires --events jsonl, --interval at least 1s and a positive --approval-timeout")
		}
		if c.requireExternalTLS && !c.apply {
			return fmt.Errorf("--require-external-tls requires --apply")
		}
		fallthrough
	case "doctor":
		if c.allProjects && c.project != "" {
			return fmt.Errorf("choose --all or --project")
		}
	case "status":
		if c.planID != "" && (c.project != "" || c.deployment != "") {
			return fmt.Errorf("--plan cannot be combined with project or deployment filters")
		}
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
	case "plan":
		if c.operation != "deploy" && c.operation != "retire" {
			return fmt.Errorf("plan requires deploy or retire")
		}
		if c.project != "" && c.operation == "retire" {
			return fmt.Errorf("--project selects a deploy project; retirement always covers the entire CA")
		}
		if c.requireExternalTLS && c.operation != "deploy" {
			return fmt.Errorf("--require-external-tls is available only for deployment plans")
		}
	case "trust":
		if c.stores == "" || c.stores == "none" || (c.generation != "current" && c.generation != "next") {
			return fmt.Errorf("trust requires --stores and a current or next generation")
		}

	}
	return nil
}

type managedReport struct {
	Rotation     *managedRotationRun `json:"rotation,omitempty"`
	RotationPlan *rotationInspection `json:"rotation_plan,omitempty"`
	Batch        *evidenceSummary    `json:"batch,omitempty"`
	executionResult
	Audit       *auditReport `json:"audit,omitempty"`
	destination string
	Diff        *deploymentDiff `json:"diff,omitempty"`
	Doctor      *doctorReport   `json:"doctor,omitempty"`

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
		_, err := fmt.Fprint(out, managedHelp(c.helpFor))
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	switch c.action {
	case "scaffold":
		return c.scaffold(out)
	case "context":
		return c.contextCommand(out)
	case "resolve":
		if !c.watchResolve {
			c.interval = 0
		}
		return consumer.Stream(ctx, out, c.directory, c.certificateID, c.interval)
	case "events":
		return c.replay(ctx, out)
	case "service":
		return c.service(ctx, out)
	case "watch":
		return c.watch(ctx, out, compose, docker)
	}
	report := managedReport{Version: 2, Action: c.action, CA: c.authority, Phase: "failed", Reason: "operation_failed"}
	err := c.execute(ctx, compose, docker, &report)
	if errors.Is(err, errProjectNeedsIssuance) {
		if writeErr := c.writeReport(out, report); writeErr != nil {
			return writeErr
		}
		return err
	}
	if err != nil {
		report.Detail = err.Error()
		if errors.Is(err, errDoctorAttention) {
			report.Reason = "action_required"
		}
		if errors.Is(err, errManagedExternalVerificationRequired) {
			report.Reason = "external_verification_required"
		}
	} else {
		report.Reason = "ok"
		if report.Phase == "failed" {
			report.Phase = "complete"
		}
	}
	writeErr := c.writeReport(out, report)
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
		if c.challengeDir != "" {
			return c.attestBatch(ctx, report)
		}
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
	if c.action == "history" || c.action == "inspect" {
		a, err := store.loadIndex()
		if err != nil {
			return err
		}
		if a.Version != 3 {
			return fmt.Errorf("audit commands require v3 state")
		}
		return store.audit(c, report)
	}
	if c.action == "doctor" {
		state, err := store.loadIndex()
		if err != nil {
			return err
		}
		if state.Version != 3 {
			return fmt.Errorf("doctor requires v3 state")
		}
		if state.Migration != nil {
			store.ownerDir = state.Migration.Source
		}
		return store.doctor(ctx, compose, state, c, report)
	}
	state, err := store.load()
	if c.action == "init" && errors.Is(err, os.ErrNotExist) {
		return store.initialize(c.source, c.ecdsa, c.compat, report)
	}
	if err != nil {
		return err
	}
	if state.Version != 3 && (c.action == "diff" || c.action == "status" && (c.project != "" || c.deployment != "" || c.format == "table" || c.format == "summary")) {
		return fmt.Errorf("inspection options require v3 state")
	}
	report.State = &state
	if state.Migration != nil {
		store.ownerDir = state.Migration.Source
	}
	if c.action == "rotation-plan" || c.action == "rotate" {
		if state.Version != 3 {
			return fmt.Errorf("CA rotation automation requires v3 state")
		}
		if c.action == "rotation-plan" {
			return store.inspectRotation(ctx, state, report)
		}
		return store.rotate(ctx, compose, &state, c, report)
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
	case "diff":
		return store.diff(ctx, compose, state, c, report)
	case "status":
		if c.project != "" || c.deployment != "" {
			return store.filterStatus(state, c, report)
		}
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
		if c.history || c.keepGenerations > 0 || c.olderThan > 0 {
			return store.pruneHistory(ctx, state, c, report)
		}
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
