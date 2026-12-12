package app

import (
	"context"
	"errors"
	"os"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

func (s managedStore) watchProject(ctx context.Context, run composeCommand, c managedCommand, id string, idx *watchIndex) watchResult {
	var result watchResult
	release, err := s.lockProject(ctx, id)
	if err != nil {
		result.fail("lock_unavailable")
		return result
	}
	defer release()
	current, err := idx.load(s, false)
	if err == nil {
		current, err = s.materialize(current, id)
	}
	if err != nil {
		result.fail("snapshot_unavailable")
		return result
	}
	if current.Pending != "" || current.Next != "" || current.Previous != "" {
		result.events = append(result.events, watchEvent{Event: "project.blocked", Plan: current.Pending, Status: "blocked", Reason: "authority_operation"})
		result.failed = true
		return result
	}
	row := managedRenewalProject{Project: id}
	err = s.renewLockedProject(ctx, run, c, &row, current.LookupProject(id).Pending, &current)
	result.ref = current.ProjectRefs[id]
	slot := current.LookupProject(id)
	if row.AuditStatus == "failed" {
		result.failed = true
		result.events = append(result.events, watchEvent{executionResult: row.executionResult, Event: "audit.failed", Status: "failed", Plan: row.PlanID, Reason: "audit_write_failed"})
		if row.DeploymentStatus == "complete" {
			return result
		}
	}
	switch {
	case errors.Is(err, errManagedExternalVerificationRequired):
		result.waiting = true
		event := watchEvent{Event: "approval.pending", Plan: row.PlanID, Status: "waiting"}
		if row.Approval != nil && row.Approval.Ready {
			event.Event, event.Status = "approval.ready", "ready"
		} else if info, statErr := os.Stat(s.planPath(row.PlanID)); statErr != nil {
			result.fail("plan_unavailable")
			return result
		} else {
			deadline := info.ModTime().UTC().Add(c.approvalTimeout)
			if !deadline.After(time.Now().UTC()) {
				event.Event, event.Status = "approval.overdue", "overdue"
			} else {
				result.earlier(deadline)
			}
		}
		if row.Approval != nil && len(row.Approval.Outstanding) > 0 {
			for _, check := range row.Approval.Outstanding {
				event.Check = check
				result.events = append(result.events, event)
			}
		} else {
			result.events = append(result.events, event)
		}
		return result
	case errors.Is(err, errProjectNeedsIssuance):
		result.needed = true
	case err != nil:
		result.failed = true
		reason := "renewal_failed"
		if slot.Pending != "" {
			reason = "pending_plan"
		}
		result.events = append(result.events, watchEvent{Event: "project.failed", Status: "failed", Plan: row.PlanID, Reason: reason})
		return result
	}
	for _, cert := range row.Certificates {
		event := watchEvent{Certificate: cert.ID, Event: "certificate.checked", Status: cert.Action, Reason: cert.Reason, Plan: slot.Last}
		if cert.Action == "reuse" && cert.RenewalWindowStart != nil {
			event.Window = cert.RenewalWindowStart.UTC()
			if event.Window.After(time.Now().UTC()) {
				result.earlier(event.Window)
			} else {
				// A CA-limited leaf may already be in its window with no longer lifetime available.
				event.Event, event.Status, event.Reason = "certificate.expiring", "attention", "renewal_window"
				result.needed = true
			}
		} else if row.Status == "applied" {
			event.Event, event.Status = "certificate.renewed", "verified"
			if cert.Action == "create" {
				event.Event = "certificate.created"
			}
			d := slot.Deployment
			output := s.certificateOutput(d.CertificateArtifact(cert.ID), cert.ID)
			pair, reason, err := readPEMPair(output.paths())
			if err != nil || reason != "" || certificate.Fingerprint(pair.Leaf.Raw) != d.Leaves[cert.ID] {
				result.fail("published_pair_unavailable")
				continue
			}
			event.Window = certificate.RenewalWindowStart(pair.Leaf).UTC()
			if event.Window.After(time.Now().UTC()) {
				result.earlier(event.Window)
			}
		} else {
			event.Event = "certificate.due"
		}
		result.events = append(result.events, event)
	}
	if row.Status == "applied" {
		result.events = append(result.events, watchEvent{Event: "deployment.applied", Plan: row.PlanID, Status: "verified"})
	}
	if c.live && slot.Deployment != nil {
		s.watchLive(ctx, run, c, id, slot, &result)
	}
	return result
}

// Inspect only the committed generation. Staged deployments may intentionally
// present a different leaf while approval or recovery is pending.
func (s managedStore) watchLive(ctx context.Context, run composeCommand, c managedCommand, id string, slot managed.ProjectState, result *watchResult) {
	d := slot.Deployment
	observed := func(kind, dest, check, reason string) {
		event := watchEvent{Event: kind, Deployment: dest, Check: check, Plan: slot.Last, Status: "verified", Reason: reason}
		if reason != "" {
			event.Status = "failed"
			result.failed = true
		}
		result.events = append(result.events, event)
	}
	for _, out := range d.FileOutputs() {
		reason := ""
		if err := s.inspectPublishedFile(id, out, d); err != nil {
			reason = "file_generation_mismatch"
		}
		observed("file.checked", out.ID, "", reason)
	}
	if d.ComposeFile != "" {
		dest := d.ComposeID
		if dest == "" {
			dest = "default"
		}
		reason := ""
		if err := s.inspectCompose(ctx, run, *d, c.timeout); err != nil {
			reason = "compose_unavailable"
			if errors.Is(err, errComposeChanged) {
				reason = "compose_changed"
			}
		}
		observed("compose.checked", dest, "", reason)
	}
	config, err := s.deploymentManifest(*d)
	if err != nil {
		result.fail("manifest_invalid")
		return
	}
	ca, err := s.deploymentCA(d.Issuer)
	if err != nil {
		result.fail("issuer_unavailable")
		return
	}
	checks, err := prepareManagedVerification(config)
	if err != nil {
		result.fail("invalid_checks")
		return
	}
	report, err := s.verifyManagedTLS(ctx, *d, checks, ca, c.timeout, false)
	if err != nil && len(report.Results) == 0 {
		result.fail("tls_unavailable")
		return
	}
	for _, row := range report.Results {
		reason := ""
		if row.Status != "verified" {
			reason = row.ReasonCode
			if reason == "" {
				reason = "verification_failed"
			}
		}
		dest := row.DeploymentID
		if dest == "" {
			dest = "default"
		}
		observed("tls.checked", dest, row.CheckID, reason)
	}
}
