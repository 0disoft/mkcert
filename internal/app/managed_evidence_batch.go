package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

type evidenceSummary struct {
	Created   int                      `json:"created"`
	Reused    int                      `json:"reused"`
	Accepted  int                      `json:"accepted"`
	Skipped   int                      `json:"skipped"`
	Approvals map[string]batchApproval `json:"approvals,omitempty"`
}

func evidenceFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.Name() == fileio.EnsureLockName {
			continue
		}
		if !strings.HasSuffix(e.Name(), ".json") || !e.Type().IsRegular() {
			return nil, fmt.Errorf("expected only regular evidence JSON files, found %q", e.Name())
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("empty evidence directory %q", dir)
	}
	return files, nil
}

func evidencePath(dir string, c managedChallenge) string {
	return filepath.Join(dir, "mkcert-"+c.Project+"."+c.Check+".json")
}

// Only publish new files. Repeating a batch may reuse identical exports.
// Roll back this invocation's files if publishing the plan fails.
func publishEvidence(dir string, outputs map[string]any, commit func() error) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	unlock, err := fileio.LockPEMOutputs([]string{filepath.Join(dir, "batch")})
	if err != nil {
		return err
	}
	defer unlock()
	var created []string
	rollback := func(cause error) error {
		for _, path := range created {
			cause = errors.Join(cause, os.Remove(path))
		}
		return cause
	}
	for _, path := range slices.Sorted(maps.Keys(outputs)) {
		data, err := json.MarshalIndent(outputs[path], "", "  ")
		if err != nil {
			return rollback(err)
		}
		data = append(data, '\n')
		prior, err := readBoundedRegularFile(path, maxCAStateSize)
		if err == nil {
			if !bytes.Equal(prior, data) {
				return rollback(fmt.Errorf("output %q differs; use a fresh directory", path))
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return rollback(err)
		}
		if err := fileio.WriteFiles([]fileio.Output{{Path: path, Mode: 0644, Data: data}}); err != nil {
			return rollback(err)
		}
		created = append(created, path)
	}
	if commit != nil {
		if err := commit(); err != nil {
			return rollback(err)
		}
	}
	return nil
}

func (c managedCommand) attestBatch(ctx context.Context, r *managedReport) error {
	files, err := evidenceFiles(c.challengeDir)
	if err != nil {
		return err
	}
	signer, err := loadVerifier(c.key)
	if err != nil {
		return err
	}
	key := base64.StdEncoding.EncodeToString(signer.Public().(ed25519.PublicKey))
	summary := &evidenceSummary{}
	outputs := map[string]any{}
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		var challenge managedChallenge
		if err := readCAState(path, &challenge); err != nil {
			return err
		}
		if challenge.Key != key {
			summary.Skipped++
			continue
		}
		if !challenge.validAt(time.Now()) {
			return fmt.Errorf("invalid or expired challenge in %q", path)
		}
		if r.PlanID != "" && (challenge.Plan != r.PlanID || challenge.Authority != r.CA) {
			return fmt.Errorf("mixed plans in challenge directory")
		}
		r.PlanID, r.CA = challenge.Plan, challenge.Authority
		name := evidencePath(c.outDir, challenge)
		if _, ok := outputs[name]; ok {
			return fmt.Errorf("duplicate challenge for %s/%s", challenge.Project, challenge.Check)
		}
		var proof managedExternalProof
		if err := readCAState(name, &proof); err == nil {
			if err := verifySignedObservation(challenge, proof, time.Now()); err != nil {
				return err
			}
			summary.Reused++
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		} else {
			if err := signObservation(ctx, challenge, signer, c.timeout, &proof); err != nil {
				return err
			}
			summary.Created++
		}
		outputs[name] = proof
	}
	if len(outputs) == 0 {
		return fmt.Errorf("no challenges match the supplied verifier key")
	}
	if err := publishEvidence(c.outDir, outputs, nil); err != nil {
		return err
	}
	r.Batch = summary
	return nil
}

func (s managedStore) evidenceBatch(state managed.Authority, c managedCommand, p managedPlan, scopes []managedPlan, r *managedReport) error {
	// The public report retains the original plan until all proofs validate
	// and the updated journal has been published exactly once.
	p.Evidence = maps.Clone(p.Evidence)
	if p.Evidence == nil {
		p.Evidence = map[string]managedExternalEvidence{}
	}
	targets := map[string]evidenceTarget{}
	for _, scope := range scopes {
		if c.project != "" && c.project != scope.Project {
			continue
		}
		target, err := s.evidenceTarget(state, p, scope)
		if err != nil {
			return err
		}
		targets[scope.Project] = target
	}
	if len(targets) == 0 {
		return fmt.Errorf("project outside plan")
	}
	summary := &evidenceSummary{Approvals: map[string]batchApproval{}}
	if c.action == "submit" {
		files, err := evidenceFiles(c.proofDir)
		if err != nil {
			return err
		}
		for _, path := range files {
			var proof managedExternalProof
			if err := readCAState(path, &proof); err != nil {
				return err
			}
			ch := proof.Observation.Challenge
			t, ok := targets[ch.Project]
			if !ok {
				return fmt.Errorf("proof outside project scope: %q", path)
			}
			checks := t.input.config.Checks
			i := slices.IndexFunc(checks, func(check managed.Check) bool { return check.Kind == "external_tls" && check.ID == ch.Check })
			if i < 0 {
				return fmt.Errorf("unknown external check in %q", path)
			}
			accepted, err := acceptProof(p, t, checks[i], state.ID, proof, time.Now().UTC())
			if err != nil {
				return fmt.Errorf("proof %q: %w", path, err)
			}
			if accepted {
				summary.Accepted++
			} else {
				summary.Reused++
			}
		}
	}
	outputs := map[string]any{}
	now := time.Now().UTC()
	for project, t := range targets {
		approval, err := assessProofs(p, t.scope, t.input.config, *t.deployment, state.ID, now)
		if err != nil && len(approval.Outstanding) == 0 {
			return err
		}
		summary.Approvals[project] = approval
		if !c.outstanding {
			continue
		}
		for _, check := range t.input.config.Checks {
			if !slices.Contains(approval.Outstanding, check.ID) {
				continue
			}
			challenge, err := s.issueChallenge(state, p, t, check, now)
			if err != nil {
				return err
			}
			id := project + "/" + check.ID
			prior := p.Evidence[id]
			expected := challenge
			expected.Nonce, expected.Issued, expected.Expires = prior.Challenge.Nonce, prior.Challenge.Issued, prior.Challenge.Expires
			if prior.Proof == nil && prior.Challenge.validAt(now) && expected == prior.Challenge {
				challenge = prior.Challenge
				summary.Reused++
			} else {
				p.Evidence[id] = managedExternalEvidence{Challenge: challenge}
				summary.Created++
			}
			outputs[evidencePath(c.outDir, challenge)] = challenge
		}
	}
	commit := func() error {
		if summary.Created+summary.Accepted == 0 {
			return nil
		}
		return s.savePlan(&p)
	}
	if c.outstanding {
		if err := publishEvidence(c.outDir, outputs, commit); err != nil {
			return err
		}
	} else if err := commit(); err != nil {
		return err
	}
	r.Batch, r.Plan = summary, &p
	return nil
}
