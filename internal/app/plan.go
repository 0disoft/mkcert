package app

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
)

type pairDecision struct {
	action        string
	reason        string
	caState       string
	notAfter      *time.Time
	currentExpiry *time.Time
	renewalWindow *time.Time
}

type issuanceResult struct {
	ID                 string     `json:"id,omitempty"`
	Action             string     `json:"action"`
	ReasonCode         string     `json:"reason_code"`
	CAState            string     `json:"ca_state,omitempty"`
	CertFile           string     `json:"cert_file"`
	KeyFile            string     `json:"key_file"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	CurrentNotAfter    *time.Time `json:"current_not_after,omitempty"`
	RenewalWindowStart *time.Time `json:"renewal_window_start,omitempty"`
	Error              string     `json:"error,omitempty"`
}

func reportPair(out certificateOutput, decision pairDecision, err error) issuanceResult {
	result := issuanceResult{
		Action: decision.action, ReasonCode: decision.reason, CAState: decision.caState,
		CertFile: out.file, KeyFile: out.keyFile, NotAfter: decision.notAfter,
		CurrentNotAfter: decision.currentExpiry, RenewalWindowStart: decision.renewalWindow,
	}
	if err != nil {
		result.Action, result.Error, result.NotAfter = "failed", err.Error(), nil
		if result.ReasonCode == "" {
			result.ReasonCode = "pair_unavailable"
		}
	}
	return result
}

func (s *issuanceSession) assessPair(pair existingPair, spec *issuanceSpec, createCA bool) (pairDecision, error) {
	ca, err := s.publicCA(createCA)
	var roots *x509.CertPool
	if err == nil && ca != nil && pair.leaf != nil {
		roots = s.verificationRoots()
	}
	if err != nil {
		decision := pairHistory(pair)
		decision.reason, decision.caState = "ca_unavailable", "unavailable"
		return decision, err
	}
	return assessIssuance(pair, spec, ca, roots, time.Now())
}

func pairHistory(pair existingPair) pairDecision {
	decision := pairDecision{action: "renew", reason: pair.reason}
	if pair.reason == "pair_missing" {
		decision.action = "create"
	}
	if pair.leaf != nil {
		decision.currentExpiry = &pair.leaf.NotAfter
		if pair.leaf.NotBefore.Before(pair.leaf.NotAfter) {
			start := certificate.RenewalWindowStart(pair.leaf)
			decision.renewalWindow = &start
		}
	}
	return decision
}

// assessIssuance is shared by normal and managed plans. The caller owns
// the template and supplies the observed pair and issuer, without any I/O here.
func assessIssuance(pair existingPair, spec *issuanceSpec, ca *x509.Certificate, roots *x509.CertPool, now time.Time) (pairDecision, error) {
	decision := pairHistory(pair)
	if ca == nil {
		decision.caState = "missing"
		if pair.leaf != nil {
			decision.reason = "ca_missing"
		}
		return decision, nil
	}
	tpl := &spec.template
	if err := certificate.SetLeafValidity(tpl, ca, now, spec.days); err != nil {
		decision.reason, decision.caState = "ca_not_valid", "invalid"
		return decision, err
	}
	decision.caState, decision.notAfter = "present", &tpl.NotAfter
	if pair.leaf != nil {
		decision.reason = certificate.ReuseReason(pair.leaf, tpl, ca, roots, spec.days, spec.ecdsa)
		if decision.reason == "valid_pair" {
			decision.action, decision.notAfter = "reuse", &pair.leaf.NotAfter
		}
	}
	return decision, nil
}

func (s *issuanceSession) planPairAt(spec issuanceSpec, paths []string) (pairDecision, error) {
	pair, err := readExistingPair(paths)
	if err != nil {
		return pairDecision{}, err
	}
	return s.assessPair(pair, &spec, false)
}

func (m *mkcert) inspectPairPaths(out certificateOutput, project bool) ([]string, error) {
	validator, err := m.newOutputPathValidator()
	if err != nil {
		return nil, err
	}
	return inspectPairPaths(&validator, out, project)
}

func inspectPairPaths(validator *outputPathValidator, out certificateOutput, project bool) ([]string, error) {
	original := out.paths()
	paths, err := validator.paths(original)
	if err != nil {
		return nil, err
	}
	if project {
		for i, path := range paths {
			if !fileio.SamePath(original[i], path) {
				return nil, fmt.Errorf("output %q resolved to a different location after project validation", original[i])
			}
		}
	}
	return paths, nil
}

func (m *mkcert) planCertificate(tpl *x509.Certificate, out certificateOutput, stdout io.Writer) error {
	session := issuanceSession{root: m}
	var decision pairDecision
	paths, err := m.inspectPairPaths(out, false)
	if err == nil {
		decision, err = session.planPairAt(issuanceSpec{template: *tpl, days: m.days, ecdsa: m.ecdsa}, paths)
	}
	result := reportPair(out, decision, err)
	if m.jsonOutput {
		return errors.Join(err, writeIssuanceJSON(stdout, struct {
			SchemaVersion int `json:"schema_version"`
			issuanceResult
		}{1, result}))
	}
	return errors.Join(err, writeIssuanceResult(stdout, result))
}

func writeIssuanceJSON(w io.Writer, report any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func writeIssuanceResult(w io.Writer, result issuanceResult) error {
	if result.ID != "" {
		if _, err := fmt.Fprintf(w, "%q: ", result.ID); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "%s [%s] %q and %q\n", result.Action, result.ReasonCode, result.CertFile, result.KeyFile)
	if err != nil {
		return err
	}
	if result.RenewalWindowStart != nil {
		_, err = fmt.Fprintf(w, "  Existing pair expires %s (renewal window opens %s).\n",
			result.CurrentNotAfter.Format(time.RFC3339), result.RenewalWindowStart.Format(time.RFC3339))
		if err != nil {
			return err
		}
	}
	if result.CAState == "missing" {
		_, err = fmt.Fprintln(w, "  No local CA is present. Issuance will need to initialize it.")
	}
	if result.Error != "" && err == nil {
		_, err = fmt.Fprintln(w, "  "+result.Error)
	}
	return err
}
