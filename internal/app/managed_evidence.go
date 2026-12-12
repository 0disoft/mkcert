package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/verification"
)

const managedChallengeLifetime = 15 * time.Minute

var errManagedExternalVerificationRequired = errors.New("external TLS verification is required before deployment can complete")

type managedChallenge struct {
	Epoch           uint64    `json:"ca_epoch,omitempty"`
	ProjectRevision uint64    `json:"project_revision,omitempty"`
	DeploymentID    string    `json:"deployment_id,omitempty"`
	Version         int       `json:"schema_version"`
	Operation       string    `json:"operation,omitempty"`
	Authority       string    `json:"ca_id"`
	Plan            string    `json:"plan_id"`
	Revision        uint64    `json:"authority_revision"`
	Project         string    `json:"project_id"`
	Digest          string    `json:"project_sha256"`
	Artifact        string    `json:"artifact"`
	Check           string    `json:"check_id"`
	Nonce           string    `json:"nonce"`
	Address         string    `json:"address"`
	ServerName      string    `json:"server_name"`
	Key             string    `json:"verifier_key"`
	CA              string    `json:"ca_sha256"`
	Leaf            string    `json:"leaf_sha256"`
	Root            string    `json:"root_pem"`
	Issued          time.Time `json:"issued_at"`
	Expires         time.Time `json:"expires_at"`
}

type managedObservation struct {
	Challenge managedChallenge `json:"challenge"`
	Leaf      string           `json:"observed_leaf_sha256"`
	At        time.Time        `json:"observed_at"`
}

type managedExternalProof struct {
	Observation managedObservation `json:"observation"`
	Signature   []byte             `json:"signature"`
}

type managedExternalEvidence struct {
	Challenge managedChallenge      `json:"challenge"`
	Proof     *managedExternalProof `json:"proof,omitempty"`
}

type managedVerifierSecret struct {
	Version int    `json:"schema_version"`
	Seed    []byte `json:"ed25519_seed"`
}

func decodeManagedVerifier(value string) (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != value {
		return nil, fmt.Errorf("verifier_key must be a base64-encoded Ed25519 public key")
	}
	return ed25519.PublicKey(key), nil
}

func validateExternalCheck(check managed.Check, cert managed.Certificate, template *x509.Certificate) error {
	if cert.Client || check.Target != "" || check.ClientTarget != "" || check.ClientProbe != nil ||
		check.ClientCertificate != nil || check.HealthPath != nil || check.Service != "" || check.Port != 0 || check.Path != "" {
		return fmt.Errorf("external_tls checks a public server certificate and accepts no local runtime fields")
	}
	if _, err := decodeManagedVerifier(check.VerifierKey); err != nil {
		return err
	}
	parsed, err := prepareProjectTLSEndpoints(projectEndpointList{{Address: check.Address, ServerName: check.ServerName}})
	if err != nil {
		return err
	}
	return template.VerifyHostname(parsed[0].Name)
}

func generateManagedVerifier(path string) (string, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	if err := writeManagedEvidenceFile(path, managedVerifierSecret{Version: 1, Seed: key.Seed()}, 0600); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

func writeManagedEvidenceFile(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeNewManagedFile(fileio.Output{Path: path, Data: append(data, '\n'), Mode: mode, Private: mode == 0600})
}

func (c managedChallenge) validAt(now time.Time) bool {
	validVersion := (c.Version == 1 && c.Operation == "") || (c.Version == 2 && c.Operation == "deploy")
	if c.Version == 3 {
		validVersion = (c.Operation == "deploy" || c.Operation == "retire") && c.Epoch > 0 && c.ProjectRevision > 0 && managedID.MatchString(c.DeploymentID)
	}
	return validVersion && managedID.MatchString(c.Authority) && managedID.MatchString(c.Project) &&
		managedID.MatchString(c.Check) && operationID.MatchString(c.Plan) && operationID.MatchString(c.Nonce) &&
		managedFingerprint(c.CA) && managedFingerprint(c.Leaf) && managedFingerprint(c.Digest) &&
		operationID.MatchString(c.Artifact) && c.Revision != 0 && !c.Issued.IsZero() &&
		c.Expires.Sub(c.Issued) == managedChallengeLifetime && !now.Before(c.Issued.Add(-time.Minute)) && now.Before(c.Expires)
}

func (o managedObservation) signingBytes() ([]byte, error) {
	data, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	domain := "mkcert managed external TLS observation v1\x00"
	if o.Challenge.Version == 2 {
		domain = "mkcert managed external TLS observation v2\x00"
	}
	if o.Challenge.Version == 3 {
		domain = "mkcert managed external TLS observation v3\x00"
	}
	return append([]byte(domain), data...), nil
}

func attestManagedChallenge(ctx context.Context, challengePath, keyPath, out string, timeout time.Duration, report *managedReport) error {
	var c managedChallenge
	if err := readCAState(challengePath, &c); err != nil {
		return err
	}
	signer, err := loadVerifier(keyPath)
	if err != nil {
		return err
	}
	var proof managedExternalProof
	if err := signObservation(ctx, c, signer, timeout, &proof); err != nil {
		return err
	}
	report.CA, report.Project, report.PlanID = c.Authority, c.Project, c.Plan
	return writeManagedEvidenceFile(out, proof, 0644)
}

func loadVerifier(keyPath string) (ed25519.PrivateKey, error) {
	var secret managedVerifierSecret
	if err := readCAState(keyPath, &secret); err != nil {
		return nil, err
	}
	if secret.Version != 1 || len(secret.Seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid Ed25519 verifier private key file")
	}
	return ed25519.NewKeyFromSeed(secret.Seed), nil

}

func signObservation(ctx context.Context, c managedChallenge, signer ed25519.PrivateKey, timeout time.Duration, proof *managedExternalProof) error {
	if !c.validAt(time.Now()) {
		return fmt.Errorf("external TLS challenge is invalid, expired or not yet valid")
	}
	key, err := decodeManagedVerifier(c.Key)
	if err != nil {
		return err
	}
	if !key.Equal(signer.Public()) {
		return fmt.Errorf("private key does not match the challenge's enrolled verifier")
	}
	block, rest := pem.Decode([]byte(c.Root))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || certificate.Fingerprint(block.Bytes) != c.CA {
		return fmt.Errorf("invalid root certificate or CA pin in external challenge")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if err := checkPublicRoot(root, true); err != nil {
		return err
	}
	parsed, err := prepareProjectTLSEndpoints(projectEndpointList{{Address: c.Address, ServerName: &c.ServerName}})
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	check := verification.Result{Endpoint: c.Address, ServerName: c.ServerName, ProjectSHA256: c.Leaf, ProjectID: c.Project, CheckID: c.Check}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := verification.VerifyEndpoint(ctx, parsed[0].Endpoint, roots, nil, &check); err != nil {
		return fmt.Errorf("external TLS check %q failed [%s]: %w", c.Check, check.ReasonCode, err)
	}
	now := time.Now().UTC()
	if !c.validAt(now) {
		return fmt.Errorf("external TLS challenge expired during verification")
	}
	observation := managedObservation{Challenge: c, Leaf: check.ServerSHA256, At: now}
	message, err := observation.signingBytes()
	if err != nil {
		return err
	}

	*proof = managedExternalProof{Observation: observation, Signature: ed25519.Sign(signer, message)}
	return nil
}

func (s managedStore) handleExternalEvidence(state managed.Authority, c managedCommand, report *managedReport) error {
	p, err := s.loadPlan(c.planID)
	if err != nil {
		return err
	}
	report.PlanID, report.Plan, report.Phase = p.ID, &p, p.Phase
	scopes, err := p.externalEvidenceScopes(state)
	if err != nil {
		return err
	}
	if c.outstanding || c.proofDir != "" {
		return s.evidenceBatch(state, c, p, scopes, report)
	}
	project, checkID := c.project, c.check
	var proof managedExternalProof
	if c.action == "submit" {
		if err := readCAState(c.proof, &proof); err != nil {
			return err
		}
		project, checkID = proof.Observation.Challenge.Project, proof.Observation.Challenge.Check
	}
	scopeIndex := slices.IndexFunc(scopes, func(scope managedPlan) bool { return scope.Project == project })
	if scopeIndex == -1 {
		return fmt.Errorf("project %q is outside the %s plan", project, p.Kind)
	}
	target, err := s.evidenceTarget(state, p, scopes[scopeIndex])
	if err != nil {
		return err
	}
	input := target.input
	i := slices.IndexFunc(input.config.Checks, func(check managed.Check) bool { return check.ID == checkID && check.Kind == "external_tls" })
	if i == -1 {
		return fmt.Errorf("external TLS check %q is outside the %s plan", checkID, p.Kind)
	}
	check := input.config.Checks[i]
	if p.Evidence == nil {
		p.Evidence = make(map[string]managedExternalEvidence)
	}
	id := project + "/" + checkID
	now := time.Now().UTC()
	report.Project = project
	if c.action == "challenge" {
		challenge, err := s.issueChallenge(state, p, target, check, now)
		if err != nil {
			return err
		}
		if err := writeManagedEvidenceFile(c.out, challenge, 0644); err != nil {
			return err
		}
		p.Evidence[id] = managedExternalEvidence{Challenge: challenge}
		return s.savePlan(&p)
	}
	_, err = acceptProof(p, target, check, state.ID, proof, now)
	if err != nil {
		return err
	}
	return s.savePlan(&p)
}

func (p managedPlan) externalEvidenceScopes(state managed.Authority) ([]managedPlan, error) {
	pending, _ := p.reservation(state)
	if !p.currentFor(state) || p.Current != state.Current || p.OldCA != state.Previous ||
		(pending != "" && pending != p.ID) {
		return nil, fmt.Errorf("external verification requires an unchanged plan")
	}
	if p.Kind == "retire" && (p.Phase == "planned" || p.Phase == "removing") {
		return p.retirementScopes(state)
	}
	if p.requiresDeploymentEvidence() && pending == p.ID && p.Phase == managedAwaitingExternal {
		return []managedPlan{p}, nil
	}
	return nil, fmt.Errorf("external verification requires a retirement plan or a deployment awaiting external verification")
}

func (p managedPlan) externalEvidencePurpose() (int, string) {
	if p.Version == 3 {
		return 3, p.Kind
	}
	if p.requiresDeploymentEvidence() {
		return 2, p.Kind
	}
	return 1, ""
}

func validateExternalEvidence(entry managedExternalEvidence, p, scope managedPlan, check managed.Check, deployment managed.Deployment, authority string, now time.Time) error {
	c := entry.Challenge
	version, operation := p.externalEvidencePurpose()
	if p.Version == 3 && entry.Proof != nil && (c.Epoch != p.Epoch || c.ProjectRevision != scope.ProjectRevision || c.DeploymentID != check.DeploymentID()) {
		return fmt.Errorf("external TLS proof for %s/%s is outside the current deployment scope", scope.Project, check.ID)
	}
	if entry.Proof == nil || !c.validAt(now) ||
		c.Version != version || c.Operation != operation ||
		c.Plan != p.ID || c.Revision != p.Revision || c.Authority != authority ||
		c.Project != scope.Project || c.Digest != scope.Digest || c.Check != check.ID ||
		c.Artifact != deployment.Artifact || c.Leaf != deployment.Leaves[check.Certificate] ||
		c.CA != p.Current || c.Key != check.VerifierKey {
		return fmt.Errorf("external TLS proof for %s/%s is missing, expired or outside the current %s scope", scope.Project, check.ID, p.Kind)
	}
	return verifySignedObservation(c, *entry.Proof, now)
}

func verifySignedObservation(c managedChallenge, proof managedExternalProof, now time.Time) error {
	o := proof.Observation
	if o.Challenge != c || o.Leaf != c.Leaf ||
		o.At.Before(c.Issued.Add(-time.Minute)) || !o.At.Before(c.Expires) ||
		o.At.After(now.Add(time.Minute)) {
		return fmt.Errorf("external TLS proof for %s/%s does not match the current challenge", c.Project, c.Check)
	}
	key, err := decodeManagedVerifier(c.Key)
	if err != nil {
		return err
	}
	message, err := o.signingBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, message, proof.Signature) {
		return fmt.Errorf("external TLS signature for %s/%s is invalid", c.Project, c.Check)
	}
	return nil
}

func requireDeploymentProofs(p managedPlan, config managed.Project, authority string, now time.Time) error {
	_, err := deploymentApproval(p, config, authority, now)
	return err
}

type batchApproval struct {
	Groups      []quorumResult `json:"groups,omitempty"`
	Ready       bool           `json:"ready"`
	Outstanding []string       `json:"outstanding_checks,omitempty"`
}

func deploymentApproval(p managedPlan, config managed.Project, authority string, now time.Time) (batchApproval, error) {
	var approval batchApproval
	if p.Deployment == nil {
		return approval, fmt.Errorf("the deployment plan has no candidate artifact")
	}
	return assessProofs(p, p, config, *p.Deployment, authority, now)
}

type quorumResult struct {
	ID      string `json:"id"`
	Minimum int    `json:"minimum"`
	Valid   int    `json:"valid"`
}

// The signed challenge binds the full manifest digest, including both policies.
// Validate each proof against its candidate before counting independent keys.
func assessProofs(p, scope managedPlan, cfg managed.Project, d managed.Deployment, authority string, now time.Time) (batchApproval, error) {
	var a batchApproval
	invalid := map[string]error{}
	keys := map[string]string{}
	var required []string
	for _, check := range cfg.Checks {
		if check.Kind != "external_tls" {
			continue
		}
		keys[check.ID] = check.VerifierKey
		if cfg.Approval == nil {
			required = append(required, check.ID)
		}
		entry := p.Evidence[scope.Project+"/"+check.ID]
		if err := validateExternalEvidence(entry, p, scope, check, d, authority, now); err != nil {
			invalid[check.ID] = err
		}
	}
	if len(keys) == 0 && p.Kind != "retire" {
		return a, fmt.Errorf("the deployment plan has no required external TLS checks")
	}
	var failures []error
	need := func(id string) {
		if err := invalid[id]; err != nil {
			a.Outstanding = append(a.Outstanding, id)
			failures = append(failures, err)
		}
	}
	if policy := cfg.Approval; policy != nil {
		required = policy.Required
		for _, g := range policy.Groups {
			verified := map[string]bool{}
			for _, id := range g.Checks {
				if invalid[id] == nil {
					verified[keys[id]] = true
				}
			}
			a.Groups = append(a.Groups, quorumResult{g.ID, g.Minimum, len(verified)})
			if len(verified) < g.Minimum {
				for _, id := range g.Checks {
					if !verified[keys[id]] {
						need(id)
					}
				}
			}
		}
	}
	for _, id := range required {
		need(id)
	}
	if len(failures) > 0 {
		return a, errors.Join(failures...)
	}
	if p.Kind == "retire" && cfg.Approval != nil {
		// A quorum cannot substitute for coverage of a different certificate.
		all := cfg.Checks
		cfg.Checks = slices.DeleteFunc(slices.Clone(cfg.Checks), func(c managed.Check) bool { return invalid[c.ID] != nil })
		if err := (managedProjectInput{config: cfg}).retirementCoverage(); err != nil {
			for _, check := range all {
				if invalid[check.ID] != nil && !slices.ContainsFunc(cfg.Checks, func(other managed.Check) bool {
					return (other.Kind == "tls" || other.Kind == "external_tls") && (other.Certificate == check.Certificate || other.ClientCertificate != nil && *other.ClientCertificate == check.Certificate)
				}) {
					a.Outstanding = append(a.Outstanding, check.ID)
				}
			}
			return a, err
		}
	}
	a.Ready = true
	return a, nil
}

func (s managedStore) requireExternalProofs(state managed.Authority, p managedPlan, scopes []managedPlan) error {
	now := time.Now().UTC()
	var earliest time.Time
	for _, scope := range scopes {
		if p.Version == 3 {
			scope.ProjectRevision = state.LookupProject(scope.Project).Revision
		}
		input, err := s.checkedPlanProject(state, scope)
		if err != nil {
			return err
		}
		d := state.LookupProject(scope.Project).Deployment
		if d == nil {
			return fmt.Errorf("project %q has no deployed artifact", scope.Project)
		}
		if _, err := assessProofs(p, scope, input.config, *d, state.ID, now); err != nil {
			return err
		}
		for _, check := range input.config.Checks {
			if check.Kind != "external_tls" {
				continue
			}
			entry := p.Evidence[scope.Project+"/"+check.ID]
			expires := entry.Challenge.Expires
			if entry.Proof != nil && expires.After(now) && (earliest.IsZero() || expires.Before(earliest)) {
				earliest = expires
			}
		}
	}
	if !earliest.IsZero() && !time.Now().Before(earliest) {
		return fmt.Errorf("external TLS proof expired during retirement verification")
	}
	return nil
}

type evidenceTarget struct {
	scope      managedPlan
	input      managedProjectInput
	deployment *managed.Deployment
}

func (s managedStore) evidenceTarget(state managed.Authority, p, scope managedPlan) (evidenceTarget, error) {
	project := scope.Project
	if p.Version == 3 && p.Kind == "retire" {
		scope.ProjectRevision = state.LookupProject(project).Revision
	}
	input, err := s.checkedPlanProject(state, scope)
	if err != nil {
		return evidenceTarget{}, err
	}
	deployment := p.Deployment
	if p.Kind == "retire" {
		if err := scope.validateRetirement(state, input); err != nil {
			return evidenceTarget{}, err
		}
		deployment = state.LookupProject(project).Deployment
	}

	return evidenceTarget{scope, input, deployment}, nil
}

func (s managedStore) issueChallenge(state managed.Authority, p managedPlan, t evidenceTarget, check managed.Check, now time.Time) (managedChallenge, error) {
	scope, deployment, project := t.scope, t.deployment, t.scope.Project
	ca, err := s.certificate(p.Current, false)
	if err != nil {
		return managedChallenge{}, err
	}
	parsed, err := prepareProjectTLSEndpoints(projectEndpointList{{Address: check.Address, ServerName: check.ServerName}})
	if err != nil {
		return managedChallenge{}, err
	}
	version, operation := p.externalEvidencePurpose()
	challenge := managedChallenge{
		Version: version, Operation: operation, Authority: state.ID, Plan: p.ID, Revision: p.Revision, Project: project,
		Digest: scope.Digest, Artifact: deployment.Artifact, Check: check.ID, Nonce: newOperationID(),
		Address: parsed[0].Address, ServerName: parsed[0].Name, Key: check.VerifierKey, CA: p.Current,
		Leaf: deployment.Leaves[check.Certificate], Root: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})),
		Issued: now, Expires: now.Add(managedChallengeLifetime),
	}
	if p.Version == 3 {
		challenge.Epoch = p.Epoch
		challenge.ProjectRevision = state.LookupProject(project).Revision
		challenge.DeploymentID = check.DeploymentID()
	}

	return challenge, nil
}

func acceptProof(p managedPlan, t evidenceTarget, check managed.Check, authority string, proof managedExternalProof, now time.Time) (bool, error) {
	scope, deployment, project, checkID := t.scope, t.deployment, t.scope.Project, check.ID
	id := project + "/" + checkID
	stored := p.Evidence[id]
	if accepted := stored.Proof; accepted != nil && !bytes.Equal(accepted.Signature, proof.Signature) {
		return false, fmt.Errorf("external TLS challenge for %s/%s has already been used; issue a fresh challenge", project, checkID)
	}
	duplicate := stored.Proof != nil
	stored.Proof = &proof
	if err := validateExternalEvidence(stored, p, scope, check, *deployment, authority, now); err != nil {
		return false, err
	}
	p.Evidence[id] = stored
	return !duplicate, nil
}
