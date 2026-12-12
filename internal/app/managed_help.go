package app

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Required and optional names drive validation, help and shell completion.
// Value-dependent rules (such as renew modes) stay in managedCommand.validate.
type managedSpec struct {
	name, required, optional, description string
}

var managedCommands = []managedSpec{
	{"scaffold", "project ca out", "preset name", "Create a validated project manifest without overwriting files. Repeat --name for additional SANs."},
	{"context", "", "state ca project", "set --state DIR --ca ID [--project ID] saves user defaults. show prints them and clear removes them."},
	{"resolve", "directory certificate", "format watch interval", "Print selected PEM paths as JSON. --watch streams changes until interrupted."},
	{"upgrade", "state ca", "check out verify revert", "Migrate v2 state. Choose exactly one of --check, --out DIR, --verify or --revert."},
	{"init", "state ca", "from-caroot ecdsa compat-v2", "Create a managed authority or import a local root."},
	{"migrate-project", "ca project config out", "", "Convert a legacy project to a managed manifest."},
	{"validate", "config", "ca compose timeout", "Check a manifest without registration. --timeout requires --compose."},
	{"register", "state ca config", "legacy", "Register the current project configuration."},
	{"unregister", "state ca project", "confirm-inactive timeout", "Remove a project after retiring its consumers."},
	{"prune", "state ca", "apply timeout history keep-generations older-than", "Preview removable artifacts. History options select snapshots and plans only. Use --apply to delete eligible entries."},
	{"events", "state ca", "project since cursor follow", "Replay retained JSONL events after --cursor SEQUENCE. --follow waits for new records."},
	{"service", "state ca", "project all apply live interval timeout approval-timeout parallel require-external-tls dry-run", "Install, query or uninstall a user-login watcher. Preview with install --dry-run. Only --apply enables issuance."},
	{"watch", "state ca", "project all apply live interval once events persist timeout approval-timeout parallel require-external-tls", "Monitor v3 renewal windows. Only --apply issues and deploys certificates. --live checks active deployments without repairing drift."},
	{"renew", "state ca", "project all independent rotation check apply resume-ready timeout parallel require-external-tls", "Choose --check, --apply or --resume-ready. Select --project ID or --all.\nUse --all --independent for --rotation or --resume-ready.\n--require-external-tls requires --apply."},
	{"plan", "state ca", "project operation timeout parallel require-external-tls", "Plan a deployment or retirement. --project and --require-external-tls apply only to deploy."},
	{"apply", "state ca plan", "deployment", "Apply a plan. Select a deployment for manual rollouts only. Schema 8 and 9 rollout policies run in declared order."},
	{"resume", "state ca plan", "deployment", "Continue an interrupted plan or verify submitted approvals."},
	{"rollback", "state ca plan", "deployment group", "Restore a plan, a staged --deployment or a failed --group. Choose at most one selector."},
	{"verifier-keygen", "out", "", "Create a verifier key and report its public key."},
	{"challenge", "state ca plan", "project check out outstanding out-dir", "Use --project ID --check ID --out FILE or --outstanding --out-dir DIR."},
	{"attest", "key", "challenge out challenge-dir out-dir timeout", "Use --challenge FILE --out FILE or --challenge-dir DIR --out-dir DIR for matching challenges."},
	{"submit", "state ca plan", "proof proof-dir", "Use --proof FILE or --proof-dir DIR. Validate every proof before saving."},
	{"diff", "state ca", "project deployment timeout require-external-tls format plan operation", "Preview a deployment or use --plan ID --operation resume|rollback for a read-only recovery preview."},
	{"doctor", "state ca", "all project format timeout", "Inspect recorded trust, projects, deployments and approvals. Select --all or --project ID."},
	{"history", "state ca", "project limit since operation status cursor", "List retained managed plans, optionally scoped to a project."},
	{"inspect", "state ca plan", "", "Inspect a retained plan and its deployment audit."},
	{"status", "state ca", "plan project deployment format", "Show authority state and optionally a saved plan."},
	{"rotation-plan", "state ca", "format", "Inspect CA rotation prerequisites without changing trust, certificates or plans."},
	{"rotate", "state ca", "apply resume confirm-retire ecdsa timeout parallel format", "Start with --apply. Continue with --resume. To retire the old CA, use --resume --confirm-retire ROTATION_ID."},
	{"prepare-ca", "state ca", "ecdsa", "Prepare a new root for CA rotation."},
	{"activate-ca", "state ca", "", "Activate the prepared root after verifying trust."},
	{"rollback-ca", "state ca", "", "Return to the previous root when safe."},
	{"trust", "state ca stores", "generation", "Register a CA generation in selected trust stores."},
	{"export-ca", "state ca out", "overlap", "Export public root certificates."},
}

func lookupManaged(name string) (managedSpec, bool) {
	for _, s := range managedCommands {
		if s.name == name {
			return s, true
		}
	}
	return managedSpec{}, false
}

func (s managedSpec) options() []string {
	names := strings.Fields(s.required + " " + s.optional)
	if slices.Contains(names, "state") && s.name != "context" {
		names = append(names, "no-context")
	}
	return names
}

func (s managedSpec) synopsis() string {
	var line strings.Builder
	line.WriteString("mkcert managed " + s.name)
	if s.name == "service" {
		line.WriteString(" install|status|uninstall")
	}
	if s.name == "context" {
		line.WriteString(" set|show|clear")
	}
	optional := strings.Fields(s.optional + " no-context")
	for _, option := range s.options() {
		label := "--" + option
		switch option {
		case "preset":
			label += " file|compose|mtls|multi"
		case "name":
			label += " NAME"
		case "certificate":
			label += " ID"
		case "state", "from-caroot", "directory", "proof-dir", "challenge-dir", "out-dir":
			label += " DIR"
		case "ca", "project", "plan", "group", "deployment", "confirm-retire":
			label += " ID"
		case "out":
			if s.name == "upgrade" {
				label += " DIR"
			} else {
				label += " FILE"
			}
		case "config", "legacy", "challenge", "key", "proof":
			label += " FILE"
		case "cursor":
			label += " TOKEN"
		case "status":
			label += " STATUS"
		case "parallel", "keep-generations", "limit":
			label += " N"
		case "events":
			label += " jsonl"
		case "timeout", "since", "older-than", "interval", "approval-timeout":
			label += " DURATION"
		case "format":
			if s.name == "resolve" {
				label += " json"
			} else {
				label += " json|table|summary"
			}
		case "generation":
			label += " current|next"
		case "operation":
			if s.name == "diff" {
				label += " deploy|resume|rollback"
			} else {
				label += " deploy|retire"
			}
			if s.name == "history" {
				label += "|apply|resume|rollback"
			}
		case "stores":
			label += " system[,nss,java]"
		case "check":
			if s.name == "challenge" {
				label += " ID"
			}
		}
		if slices.Contains(optional, option) {
			label = "[" + label + "]"
		}
		line.WriteString(" " + label)
	}
	return line.String()
}

func managedUsage() string {
	var b strings.Builder
	b.WriteString("Managed projects (v3):\n")
	for _, s := range managedCommands {
		fmt.Fprintln(&b, "  "+s.synopsis())
	}
	b.WriteString("  mkcert managed COMMAND --help\n")
	return b.String()
}

func (s managedSpec) help(flags *flag.FlagSet) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: %s\n\n%s\n\nOptions:\n", s.synopsis(), s.description)
	for _, name := range s.options() {
		f := flags.Lookup(name)
		usage := f.Usage
		if s.name == "events" && name == "cursor" {
			usage = "last consumed sequence (exclusive)"
		}
		if s.name == "events" && name == "since" {
			usage = "replay events within a duration such as 24h"
		}
		if s.name == "resolve" && name == "format" {
			usage = "output format: json"
		}
		if name == "deployment" && (s.name == "status" || s.name == "diff") {
			usage = "filter by deployment ID"
		}
		if name == "all" && s.name == "doctor" {
			usage = "inspect all registered projects"
		}
		if name == "check" && s.name == "upgrade" {
			usage = "check whether v2 state can be migrated"
		}
		if name == "out" && s.name == "upgrade" {
			usage = "new state directory"
		}
		if name == "parallel" {
			usage = "maximum concurrency (1-4)"
		}
		if f.DefValue != "" && f.DefValue != "false" {
			usage += " (default " + f.DefValue + ")"
		}
		fmt.Fprintf(&b, "  --%-23s %s\n", name, usage)
	}
	return b.String()
}

func managedHelp(name string) string {
	if spec, ok := lookupManaged(name); ok {
		c := managedCommand{action: name}
		return spec.help(c.flags(io.Discard))
	}
	return managedUsage()
}
