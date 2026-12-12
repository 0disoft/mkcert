package app

import (
	"crypto/x509"
	"fmt"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

type managedIssuanceDecision struct {
	spec        managed.Certificate
	certificate *x509.Certificate
	pairDecision
	prior certificateOutput
	pin   string
}

func (s managedStore) prepareManagedIssuance(p *managedPlan, project managed.Project, ca *x509.Certificate, now time.Time) ([]managedIssuanceDecision, error) {
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	decisions := make([]managedIssuanceDecision, 0, len(project.Certificates))
	for _, spec := range project.Certificates {
		template, err := projectTemplate(spec)
		if err != nil {
			return nil, err
		}
		decision := managedIssuanceDecision{spec: spec, certificate: template}
		existing := existingPair{reason: "pair_missing"}
		if previous := p.Previous; previous != nil && previous.Leaves[spec.ID] != "" {
			if previous.Issuer != p.Current {
				existing.reason = "signer_changed"
			} else {
				prior := s.certificateOutput(previous.CertificateArtifact(spec.ID), spec.ID)
				pair, reason, err := readPEMPair(prior.paths())
				pin := previous.Leaves[spec.ID]
				if err != nil || reason != "" || certificate.Fingerprint(pair.Leaf.Raw) != pin {
					return nil, fmt.Errorf("previous artifact for %q changed or is unavailable", spec.ID)
				}
				existing = existingPair{leaf: pair.Leaf}
				decision.prior, decision.pin = prior, pin
			}
		}
		request := issuanceSpec{template: *template, days: spec.Days, ecdsa: spec.ECDSA}
		decision.pairDecision, err = assessIssuance(existing, &request, ca, roots, now)
		if err != nil {
			return nil, err
		}
		if decision.action == "reuse" {
			decision.certificate = existing.leaf
		} else {
			decision.certificate = &request.template
		}
		if decision.reason == "pair_missing" {
			decision.reason = "missing_pair"
		}
		decisions = append(decisions, decision)
	}
	return decisions, nil
}

func (s managedStore) deploymentCA(issuer string) (*x509.Certificate, error) {
	ca, err := s.certificate(issuer, false)
	if err != nil {
		return nil, err
	}
	if err := checkPublicRoot(ca, true); err != nil {
		return nil, fmt.Errorf("CA in %q: %w", s.keyDir(issuer), err)
	}
	return ca, nil
}
