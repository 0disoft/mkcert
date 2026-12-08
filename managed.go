package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

const managedUsage = `Managed projects (v2):
  mkcert managed init --state DIR --ca ID [--from-caroot DIR]
  mkcert managed migrate-project --ca ID --project ID --config LEGACY --out FILE
  mkcert managed register --state DIR --ca ID --config FILE [--legacy FILE]
  mkcert managed plan --state DIR --ca ID [--project ID] [--operation deploy|retire]
  mkcert managed apply|resume|rollback --state DIR --ca ID --plan ID
  mkcert managed status --state DIR --ca ID [--plan ID]
  mkcert managed prepare-ca|activate-ca|rollback-ca --state DIR --ca ID
  mkcert managed trust --state DIR --ca ID --stores system[,nss,java] [--generation current|next]
  mkcert managed export-ca --state DIR --ca ID --out FILE [--overlap]
  mkcert managed --help
`

var managedID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var operationID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type managedCommand struct {
	action, root, authority, project, config, legacy, source, out string
	operation, planID, stores, generation                         string
	overlap, ecdsa                                                bool
	timeout                                                       time.Duration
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
	flags.StringVar(&c.planID, "plan", "", "saved plan ID")
	flags.StringVar(&c.stores, "stores", "", "trust stores")
	flags.StringVar(&c.generation, "generation", "current", "current or next")
	flags.BoolVar(&c.overlap, "overlap", false, "include both public roots")
	flags.BoolVar(&c.ecdsa, "ecdsa", false, "create an ECDSA CA")
	flags.DurationVar(&c.timeout, "timeout", 30*time.Second, "deadline per verification phase")
	if err := flags.Parse(args[1:]); err != nil {
		return nil, err
	}
	return c, c.validate(flags)
}

func (c managedCommand) validate(flags *flag.FlagSet) error {
	allowed := map[string][]string{
		"init":            {"from-caroot", "ecdsa"},
		"migrate-project": {"project", "config", "out"},
		"register":        {"config", "legacy"},
		"plan":            {"project", "operation", "timeout"},
		"apply":           {"plan"}, "resume": {"plan"}, "rollback": {"plan"},
		"status": {"plan"}, "prepare-ca": {"ecdsa"}, "activate-ca": {}, "rollback-ca": {},
		"trust": {"stores", "generation"}, "export-ca": {"out", "overlap"},
	}
	options, valid := allowed[c.action]
	if !valid || flags.NArg() != 0 {
		return fmt.Errorf("invalid managed command or positional arguments")
	}
	if c.action != "migrate-project" {
		options = append(options, "state")
		if c.root == "" {
			return fmt.Errorf("--state is required")
		}
	}
	if !managedID.MatchString(c.authority) {
		return fmt.Errorf("--ca must be a lowercase identifier")
	}
	var err error
	flags.Visit(func(f *flag.Flag) {
		if f.Name != "ca" && !slices.Contains(options, f.Name) {
			err = fmt.Errorf("--%s is unavailable for managed %s", f.Name, c.action)
		}
	})
	if err != nil {
		return err
	}
	switch c.action {
	case "migrate-project":
		if !managedID.MatchString(c.project) || c.config == "" || c.out == "" {
			return fmt.Errorf("migrate-project requires --project ID, --config FILE and --out FILE")
		}
	case "register":
		if c.config == "" {
			return fmt.Errorf("register requires --config FILE")
		}
	case "plan":
		if (c.operation != "deploy" && c.operation != "retire") || c.timeout <= 0 {
			return fmt.Errorf("plan requires deploy or retire and a positive timeout")
		}
		if c.project != "" && (!managedID.MatchString(c.project) || c.operation == "retire") {
			return fmt.Errorf("--project selects a deploy project; retirement always covers the entire CA")
		}
	case "apply", "resume", "rollback":
		if !operationID.MatchString(c.planID) {
			return fmt.Errorf("a valid --plan ID is required")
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
	Version  int                   `json:"schema_version"`
	Action   string                `json:"action"`
	CA       string                `json:"ca_id"`
	Project  string                `json:"project_id,omitempty"`
	PlanID   string                `json:"plan_id,omitempty"`
	Phase    string                `json:"phase"`
	Reason   string                `json:"reason_code"`
	Detail   string                `json:"detail,omitempty"`
	State    *managedAuthority     `json:"authority,omitempty"`
	Plan     *managedPlan          `json:"plan,omitempty"`
	TLS      *projectTLSReport     `json:"tls,omitempty"`
	Node     []nodeProbeResult     `json:"node,omitempty"`
	Trust    *publicTrustReport    `json:"trust,omitempty"`
	Projects []managedProjectProof `json:"project_checks,omitempty"`
}

func (c managedCommand) run(out io.Writer, compose composeCommand) error {
	if c.action == "help" {
		_, err := fmt.Fprint(out, managedUsage)
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report := managedReport{Version: 2, Action: c.action, CA: c.authority, Phase: "failed", Reason: "operation_failed"}
	err := c.execute(ctx, compose, &report)
	if err != nil {
		report.Detail = err.Error()
	} else {
		report.Reason = "ok"
		if report.Phase == "failed" {
			report.Phase = "complete"
		}
	}
	return errors.Join(err, writeIssuanceJSON(out, report))
}

func (c managedCommand) execute(ctx context.Context, compose composeCommand, report *managedReport) error {
	if c.action == "migrate-project" {
		report.Project = c.project
		return migrateManagedProject(c.config, c.out, c.authority, c.project)
	}
	store, err := openManagedStore(c.root, c.authority, c.action == "init")
	if err != nil {
		return err
	}
	unlock, err := lockCAState(filepath.Join(store.dir, "lock"))
	if err != nil {
		return err
	}
	defer unlock()
	state, err := store.load()
	if c.action == "init" && errors.Is(err, os.ErrNotExist) {
		return store.initialize(c.source, c.ecdsa, report)
	}
	if err != nil {
		return err
	}
	report.State = &state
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
		return store.runPlan(ctx, compose, &state, c.planID, c.action, report)
	case "export-ca":
		return store.exportRoots(state, c.out, c.overlap)
	}
	if state.Pending != "" {
		return fmt.Errorf("resolve pending plan %s with managed resume or rollback", state.Pending)
	}
	switch c.action {
	case "register":
		return store.register(ctx, compose, &state, c.config, c.legacy, report)
	case "plan":
		return store.plan(ctx, compose, state, c.operation, c.project, c.timeout, report)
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
