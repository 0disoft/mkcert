package app

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/truststore"
)

type rotationInspection struct {
	Projects     []rotationInspectionRow `json:"projects"`
	Certificates int                     `json:"certificates"`
	Dependencies int                     `json:"mtls_dependencies"`
	External     int                     `json:"external_checks"`
	Stores       int                     `json:"trust_locations"`
	Ready        int                     `json:"ready_projects"`
	Blocked      int                     `json:"blocked_projects"`
	Blockers     []string                `json:"blockers,omitempty"`
	Unconfirmed  []string                `json:"unconfirmed"`
}
type rotationInspectionRow struct {
	ID           string   `json:"project_id"`
	Certificates int      `json:"certificates"`
	Dependencies []string `json:"mtls_dependencies,omitempty"`
	External     int      `json:"external_checks"`
	Status       string   `json:"status"`
	Blockers     []string `json:"blockers,omitempty"`
}

func (s managedStore) inspectRotation(ctx context.Context, a managed.Authority, r *managedReport) error {
	result := &rotationInspection{Projects: []rotationInspectionRow{}, Unconfirmed: []string{"live_tls", "new_leaf_verification"}}
	r.RotationPlan = result
	if a.Pending != "" {
		result.Blockers = append(result.Blockers, "pending authority plan "+a.Pending)
	}
	if len(a.ProjectRefs) == 0 {
		result.Blockers = append(result.Blockers, "no registered projects")
	}
	locations := appendUniqueLocations(slices.Clone(a.Location[a.Current]), a.Location[a.Previous])
	result.Stores = len(locations)
	ca, err := s.deploymentCA(a.Current)
	if err != nil {
		result.Blockers = append(result.Blockers, err.Error())
	} else if len(locations) > 0 {
		stores := truststore.Selection{}
		for _, loc := range locations {
			stores[loc.Store] = true
		}
		for _, row := range inspectRotationLocations(ca, stores, locations) {
			if slices.Contains(locations, truststore.Location{Store: row.Store, Path: row.Path}) && (row.Trusted == nil || !*row.Trusted) {
				result.Blockers = append(result.Blockers, fmt.Sprintf("current trust unverified in %s %q", row.Store, row.Path))
			}
		}
	}
	if a.Next != "" {
		if _, err := s.verifyNextTrust(a.Next, locations); err != nil {
			result.Blockers = append(result.Blockers, err.Error())
		}
	} else if a.Previous == "" && len(locations) > 0 {
		result.Unconfirmed = append(result.Unconfirmed, "next_ca_trust")
	}
	claims := newResourceIndex(a)
	proposed := make(map[string][]string)
	for _, id := range a.ProjectIDs() {
		if err := ctx.Err(); err != nil {
			return err
		}
		slot := a.LookupProject(id)
		row := rotationInspectionRow{ID: id, Status: "ready"}
		if slot.Pending != "" {
			row.Blockers = append(row.Blockers, "pending plan "+slot.Pending)
		}
		input, err := s.registeredProject(a, id)
		if err != nil {
			row.Blockers = append(row.Blockers, err.Error())
		} else {
			proposed[id] = managedResources(managedPlan{Version: 3, Project: id, Outputs: input.fileOutputs()})
			claim := claims.entries[id]
			claim.resources = append(claim.resources, proposed[id]...)
			claims.entries[id] = claim
			row.Certificates = len(input.config.Certificates)
			for _, check := range input.config.Checks {
				if check.ClientTarget != "" {
					row.Dependencies = append(row.Dependencies, check.ClientTarget+" -> "+check.Target)
				}
				if check.Kind == "external_tls" {
					row.External++
				}
			}
			for _, check := range []error{input.retirementCoverage(), checkRotationPolicy(input, slot.Deployment), s.checkOutputs(input, slot.Deployment)} {
				if check != nil {
					row.Blockers = append(row.Blockers, check.Error())
				}
			}
			if slot.Pending == "" {
				for _, out := range input.fileOutputs() {
					if fileView(slot.Deployment, out) == nil {
						if err := s.inspectNewFileTarget(out.Directory, id); err != nil {
							row.Blockers = append(row.Blockers, err.Error())
						}
					}
				}
			}
			if d := slot.Deployment; d != nil && slot.Pending == "" {
				if err := s.recoveryArtifact(d); err != nil {
					row.Blockers = append(row.Blockers, err.Error())
				}
				for _, out := range d.FileOutputs() {
					if err := s.inspectPublishedFile(id, out, d); err != nil {
						row.Blockers = append(row.Blockers, err.Error())
					}
				}
			}
			if input.composeFile != "" && !slices.Contains(result.Unconfirmed, "compose_readiness") {
				result.Unconfirmed = append(result.Unconfirmed, "compose_readiness")
			}
		}
		result.Certificates += row.Certificates
		result.Dependencies += len(row.Dependencies)
		result.External += row.External
		result.Projects = append(result.Projects, row)
	}
	for i := range result.Projects {
		row := &result.Projects[i]
		if err := claims.checkClaims(row.ID, proposed[row.ID]); err != nil {
			row.Blockers = append(row.Blockers, err.Error())
		}
		if len(row.Blockers) > 0 {
			row.Status = "blocked"
			result.Blocked++
		} else {
			result.Ready++
		}
	}
	if result.External > 0 {
		result.Unconfirmed = append(result.Unconfirmed, "external_approval")
	}
	if result.Blocked > 0 || len(result.Blockers) > 0 {
		return fmt.Errorf("%w: CA rotation has blockers", errDoctorAttention)
	}
	return nil
}

func (d rotationInspection) display(w io.Writer, table bool) {
	fmt.Fprintf(w, "Projects %d  certificates %d  mTLS dependencies %d  external checks %d  trust locations %d\nReady %d  blocked %d\n", len(d.Projects), d.Certificates, d.Dependencies, d.External, d.Stores, d.Ready, d.Blocked)
	for _, blocker := range d.Blockers {
		fmt.Fprintln(w, "Blocked:", blocker)
	}
	fmt.Fprintln(w, "Unconfirmed:", strings.Join(d.Unconfirmed, ", "))
	if table {
		fmt.Fprintln(w, "PROJECT\tSTATUS\tCERTIFICATES\tmTLS\tEXTERNAL\tBLOCKERS")
		for _, row := range d.Projects {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%d\t%s\n", row.ID, row.Status, row.Certificates, strings.Join(row.Dependencies, ", "), row.External, strings.Join(row.Blockers, "; "))
		}
	}
}
