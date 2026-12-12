package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

func (s managedStore) applicationTrustBundle(hashes []string) ([]byte, error) {
	var bundle []byte
	for _, hash := range hashes {
		root, err := s.certificate(hash, false)
		if err != nil {
			return nil, err
		}
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
	}
	return bundle, nil
}

func applicationTrustRoots(issuer, overlap string) []string {
	roots := []string{issuer}
	if overlap != "" && overlap != issuer {
		roots = append(roots, overlap)
	}
	return roots
}

func (s managedStore) writeApplicationTrust(d *managed.Deployment, config managed.Project, issuer, overlap string) error {
	ids := config.MTLSCertificates()
	if len(ids) == 0 {
		return nil
	}
	d.TrustRoots = applicationTrustRoots(issuer, overlap)
	bundle, err := s.applicationTrustBundle(d.TrustRoots)
	if err != nil {
		return err
	}
	files := make([]fileio.Output, 0, len(ids))
	for _, id := range ids {
		if d.CertificateArtifact(id) != d.Artifact {
			continue
		}
		output := s.certificateOutput(d.Artifact, id)
		files = append(files, fileio.Output{Path: filepath.Join(filepath.Dir(output.file), "ca.pem"), Data: bundle, Mode: 0644})
	}
	return fileio.WriteFiles(files)
}

func (s managedStore) verifyApplicationTrust(d managed.Deployment, config managed.Project) error {
	ids := config.MTLSCertificates()
	if len(ids) == 0 {
		return nil
	}
	if len(d.TrustRoots) == 0 || len(d.TrustRoots) > 2 || d.TrustRoots[0] != d.Issuer ||
		(len(d.TrustRoots) == 2 && d.TrustRoots[1] == d.Issuer) {
		return fmt.Errorf("invalid application trust roots for the mTLS deployment")
	}
	expected, err := s.applicationTrustBundle(d.TrustRoots)
	if err != nil {
		return err
	}
	for _, id := range ids {
		output := s.certificateOutput(d.CertificateArtifact(id), id)
		actual, err := readManagedFile(filepath.Join(filepath.Dir(output.file), "ca.pem"))
		if err != nil || !bytes.Equal(expected, actual) {
			return fmt.Errorf("application trust bundle for certificate %q changed or is unavailable", id)
		}
	}
	return nil
}

func (s managedStore) stageOverlapDeployment(p managedPlan, config managed.Project, old *x509.Certificate) (*managed.Deployment, error) {
	previous := *p.Previous
	if previous.ProjectDigest != p.Digest {
		return nil, fmt.Errorf("deploy the registered mTLS configuration with the old CA before rotating its trust")
	}
	if err := s.verifyArtifact(previous, config, old); err != nil {
		return nil, err
	}
	d := previous
	d.Artifact = newOperationID()
	d.CertificateArtifacts = nil
	d.ComposeFile, d.ComposeName, d.ComposeDigest = p.ComposeFile, p.ComposeName, p.ComposeDigest
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(s.artifact(d.Artifact))
		}
	}()
	for _, cert := range config.Certificates {
		prior := s.certificateOutput(previous.CertificateArtifact(cert.ID), cert.ID)
		output := s.certificateOutput(d.Artifact, cert.ID)
		if err := copyManagedPEM(prior.paths(), output); err != nil {
			return nil, err
		}
	}
	if err := s.writeApplicationTrust(&d, config, p.OldCA, p.Current); err != nil {
		return nil, err
	}
	if err := s.saveArtifactManifest(d.Artifact, config); err != nil {
		return nil, err
	}
	if err := s.stageComposeArtifact(&d, config.Targets); err != nil {
		return nil, err
	}
	complete = true
	return &d, nil
}

func (p *managedPlan) needsOverlapTrust(config managed.Project) bool {
	return !p.OverlapReady && p.OldCA != "" && p.Previous != nil && p.Previous.Issuer == p.OldCA && len(config.MTLSCertificates()) > 0
}

func (s managedStore) applyOverlapTrust(ctx context.Context, compose projectCompose, cfg managed.ComposeConfiguration, p *managedPlan, config managed.Project, checks managedVerification, report *managedReport) error {
	old, err := s.certificate(p.OldCA, false)
	if err != nil {
		return err
	}
	if p.Overlap == nil {
		p.Overlap, err = s.stageOverlapDeployment(*p, config, old)
		if err != nil {
			return err
		}
		if err := s.savePlan(p); err != nil {
			return err
		}
	}
	d := *p.Overlap
	if err := s.verifyArtifact(d, config, old); err != nil {
		return err
	}
	// A progressive plan must not publish file destinations before their stage.
	if p.Rollout == nil {
		if err := s.publishOutputs(p, &d, "staged", false); err != nil {
			return err
		}
	}
	if err := s.convergeCompose(ctx, compose, d, config.Targets, d.Services, p.Timeout); err != nil {
		return err
	}
	if err := s.verifyManagedChecks(ctx, compose, cfg, d, checks, old, p.Timeout, report); err != nil {
		return fmt.Errorf("verify mTLS with the overlapping trust bundle: %w", err)
	}
	p.OverlapReady = true
	return s.savePlan(p)
}

func (p managedPlan) rollbackDeployment() *managed.Deployment {
	if p.Overlap != nil && p.Rollout == nil {
		return p.Overlap
	}
	return p.Previous
}

// A managed mTLS edge is contained in the single Compose destination.
// A file export sharing either leaf must not move ahead of that edge.
func checkRotationPolicy(input managedProjectInput, previous *managed.Deployment) error {
	cfg := input.config
	ids := cfg.MTLSCertificates()
	if previous == nil || len(ids) == 0 {
		return nil
	}
	if previous.ProjectDigest != input.digest || previous.ComposeFile != input.composeFile || previous.ComposeID != input.composeID {
		return fmt.Errorf("deploy the registered mTLS configuration with the old CA before rotating its trust")
	}
	if cfg.Rollout == nil {
		return nil
	}
	for _, stage := range cfg.Rollout.Stages {
		for _, id := range stage.Deployments {
			if id == input.composeID {
				return nil
			}
			for _, out := range input.outputs {
				if out.ID == id && slices.ContainsFunc(out.Certificates, func(cert string) bool { return slices.Contains(ids, cert) }) {
					return fmt.Errorf("file deployment %q shares an mTLS certificate and must follow Compose deployment %q", id, input.composeID)
				}
			}
		}
	}
	return fmt.Errorf("rollout does not include the mTLS Compose destination")
}

func (s managedStore) restoreComposeTrust(ctx context.Context, run composeCommand, p *managedPlan, previous *managed.Deployment, r *managedReport) error {
	scoped := *p
	candidate, prior := *p.Deployment, *previous
	candidate.Outputs, prior.Outputs = nil, nil
	scoped.Deployment, scoped.Previous, scoped.Overlap = &candidate, &prior, nil
	return s.restoreManagedDeployment(ctx, run, &scoped, candidate.ComposeID, r)
}
