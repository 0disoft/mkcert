package app

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"filippo.io/mkcert/internal/managed"
)

func (s managedStore) filterStatus(a managed.Authority, c managedCommand, r *managedReport) error {
	selected := map[string]managed.ProjectState{}
	for id, slot := range a.Projects {
		if c.project != "" && c.project != id {
			continue
		}
		if c.deployment != "" {
			d := slot.Deployment
			if d == nil || !slices.Contains(d.DestinationIDs(), c.deployment) {
				continue
			}
			filtered := *d
			if d.ComposeFile != "" && (d.ComposeID == c.deployment || d.ComposeID == "" && c.deployment == "default") {
				manifest, err := s.deploymentManifest(*d)
				if err != nil {
					return err
				}
				filtered.Leaves = make(map[string]string)
				for _, target := range manifest.Targets {
					filtered.Leaves[target.Certificate] = d.Leaves[target.Certificate]
				}
			} else {
				for _, out := range d.FileOutputs() {
					if out.ID == c.deployment {
						filtered.Leaves = fileView(d, out).Leaves
						break
					}
				}
			}
			slot.Deployment = &filtered
		}
		selected[id] = slot
	}
	if len(selected) == 0 {
		r.State = nil
		return fmt.Errorf("no matching project or active deployment")
	}
	a.Projects = selected
	r.State = &a
	r.Project = c.project
	r.destination = c.deployment
	return nil
}

func (c managedCommand) writeReport(out io.Writer, r managedReport) error {
	response := r.public()
	if c.format == "" || c.format == "json" {
		return writeIssuanceJSON(out, response)
	}
	v, ok := response.(managedResponse)
	if !ok {
		return fmt.Errorf("formatted reports require v3 state")
	}
	var b strings.Builder
	table := c.format == "table"
	fmt.Fprintf(&b, "CA %s  %s  %s\n", v.CA, v.Operation, v.Status)
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	certs := func(rows []managedRenewalCertificate) {
		for _, row := range rows {
			expiry := "-"
			if row.CurrentNotAfter != nil {
				expiry = row.CurrentNotAfter.UTC().Format("2006-01-02")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", row.ID, row.Action, row.Reason, expiry)
		}
	}
	issues := func(id string, items []doctorIssue) {
		for _, item := range items {
			args := slices.Clone(item.Next)
			for i, arg := range args {
				if strings.ContainsAny(arg, " \t\n\r\"") {
					args[i] = strconv.Quote(arg)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n  Next: %s\n", id, item.Code, item.Detail, strings.Join(args, " "))
		}
	}
	switch {
	case v.Rotation != nil:
		j := v.Rotation
		fmt.Fprintf(w, "Rotation %s  %s\n", j.ID, j.Phase)
		if recovery := j.Recovery; recovery != nil {
			fmt.Fprintf(w, "Next: %s  CA rollback available: %t\n", recovery.Next, recovery.CanRollbackCA)
			if len(recovery.Plans) > 0 {
				fmt.Fprintln(w, "Review before CA rollback:", strings.Join(recovery.Plans, ", "))
			}
		}
		if j.Phase == "awaiting_confirmation" {
			fmt.Fprintf(w, "To retire the old CA: rotate --resume --confirm-retire %s\n", j.ID)
		}
		if table {
			fmt.Fprintln(w, "PROJECT\tSTATUS\tDEPLOYMENT PLAN\tTRUST CLEANUP")
			for _, row := range j.Projects {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", row.ID, row.Status, row.Plan, row.Cleanup)
			}
		}
		if j.Retirement != "" {
			fmt.Fprintln(w, "Retirement plan:", j.Retirement)
		}
	case v.RotationPlan != nil:
		v.RotationPlan.display(w, table)
	case v.Diff != nil && v.Diff.Recovery != nil:
		d := v.Diff
		recovery := d.Recovery
		fmt.Fprintf(w, "Plan %s  %s  scope %s  affected %d  invalidates evidence: %t\n", v.PlanID, recovery.Operation, recovery.Scope, d.Affected, recovery.InvalidatesEvidence)
		fmt.Fprintln(w, "Required artifacts:", recovery.ArtifactStatus)
		if len(recovery.StageRollback) > 0 {
			fmt.Fprintln(w, "Stage-only rollback:", strings.Join(recovery.StageRollback, ", "))
		}
		if recovery.Previous != nil {
			fmt.Fprintln(w, "Previous generation:", recovery.Previous.Artifact)
		}
		if recovery.Candidate != nil {
			fmt.Fprintln(w, "Candidate generation:", recovery.Candidate.Artifact)
		}
		if recovery.NextStage != "" {
			fmt.Fprintln(w, "Next stage:", recovery.NextStage)
		}
		for _, blocker := range recovery.Blockers {
			fmt.Fprintln(w, "Blocked:", blocker)
		}
		if table {
			fmt.Fprintln(w, "DEPLOYMENT\tKIND\tPHASE\tACTION")
			for _, row := range d.Deployments {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", row.ID, row.Kind, row.Phase, row.Action)
			}
		}
	case v.Diff != nil:
		d := v.Diff
		fmt.Fprintf(w, "Project %s  create %d  renew %d  reuse %d  affected %d  unknown %d\nExternal TLS required: %t  configured: %d\n", v.Project, d.Create, d.Renew, d.Reuse, d.Affected, d.Unknown, d.Required, len(d.ExternalChecks))
		fmt.Fprintf(w, "Configuration changed: %t\n", d.Changed)
		if len(d.Removed) > 0 {
			fmt.Fprintln(w, "Removed certificates:", strings.Join(d.Removed, ", "))
		}
		if table {
			fmt.Fprintln(w, "CERTIFICATE\tACTION\tREASON\tCURRENT EXPIRY (UTC)")
			certs(d.Certificates)
			fmt.Fprintln(w, "DEPLOYMENT\tKIND\tACTION\tSERVICES")
			for _, row := range d.Deployments {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s %s\n", row.ID, row.Kind, row.Action, strings.Join(row.Services, ","), row.Detail)
			}
		}
	case v.Doctor != nil:
		d := v.Doctor
		fmt.Fprintf(w, "CA %s  trusted %d/%d recorded  healthy projects %d/%d\n", d.CA, d.Trusted, len(d.Stores), d.Healthy, len(d.Projects))
		fmt.Fprintf(w, "Certificates: %d reusable, %d renew, %d create  pending deployments %d  outstanding checks %d\n", d.Reusable, d.Renew, d.Create, d.Pending, d.Outstanding)
		issues(v.CA, d.Issues)
		for _, p := range d.Projects {
			if table {
				fmt.Fprintf(w, "Project %s  %s\n", p.ID, p.Status)
				if len(p.Certificates) > 0 {
					fmt.Fprintln(w, "CERTIFICATE\tACTION\tREASON\tCURRENT EXPIRY (UTC)")
					certs(p.Certificates)
				}
			}
			issues(p.ID, p.Issues)
		}
	case v.Authority != nil && v.Operation == "status":
		a := v.Authority
		var deployed, pending int
		for _, p := range a.Projects {
			if p.Deployment != nil {
				deployed++
			}
			if p.Pending != "" {
				pending++
			}
		}
		fmt.Fprintf(w, "Projects %d  deployed %d  pending %d  CA epoch %d\n", len(a.Projects), deployed, pending, a.Epoch)
		if a.Pending != "" {
			fmt.Fprintln(w, "Pending CA plan", a.Pending)
		}
		if v.Plan != nil {
			fmt.Fprintln(w, "Plan", v.Plan.ID, v.Plan.Operation, v.Plan.Phase)
		}
		if table {
			fmt.Fprintln(w, "PROJECT\tREVISION\tARTIFACT\tDEPLOYMENTS\tPENDING PLAN")
			for _, id := range slices.Sorted(maps.Keys(a.Projects)) {
				p := a.Projects[id]
				artifact, targets := "-", "-"
				if p.Deployment != nil {
					artifact = p.Deployment.Artifact
					targets = strings.Join(p.Deployment.Destinations, ",")
				}
				fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", id, p.Revision, artifact, targets, p.Pending)
			}
		}
	}
	if v.Detail != "" {
		fmt.Fprintln(w, v.Detail)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(out, b.String())
	return err
}
