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
	priorLeaf   *x509.Certificate
	prior       certificateOutput
	pin         string
	reason      string
}

func (s managedStore) prepareManagedIssuance(p *managedPlan, project managed.Project, ca *x509.Certificate, now time.Time) ([]managedIssuanceDecision, error) {
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	decisions := make([]managedIssuanceDecision, 0, len(project.Certificates))
	for _, spec := range project.Certificates {
		template, _, err := leafTemplate(spec.Names, spec.Client)
		if err != nil {
			return nil, err
		}
		if err := certificate.SetLeafValidity(template, ca, now, spec.Days); err != nil {
			return nil, err
		}
		decision := managedIssuanceDecision{spec: spec, certificate: template, reason: "missing_pair"}
		if previous := p.Previous; previous != nil && previous.Leaves[spec.ID] != "" {
			if previous.Issuer != p.Current {
				decision.reason = "signer_changed"
			} else {
				prior := s.certificateOutput(previous.CertificateArtifact(spec.ID), spec.ID)
				pair, reason, err := readPEMPair(prior.paths())
				pin := previous.Leaves[spec.ID]
				if err != nil || reason != "" || certificate.Fingerprint(pair.Leaf.Raw) != pin {
					return nil, fmt.Errorf("previous artifact for %q changed or is unavailable", spec.ID)
				}
				decision.priorLeaf = pair.Leaf
				decision.reason = certificate.ReuseReason(pair.Leaf, template, ca, roots, spec.Days, spec.ECDSA)
				if decision.reason == "valid_pair" {
					decision.prior, decision.pin, decision.certificate = prior, pin, pair.Leaf
				}
			}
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
