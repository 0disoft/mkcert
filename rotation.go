package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	rotationStateName = ".mkcert-ca-rotation.json"
	rotationLockName  = ".mkcert-ca-rotation.lock"
	rotationOwnerName = ".mkcert-ca-rotation-owner.json"
)

type rotationState struct {
	Version   int             `json:"schema_version"`
	Phase     string          `json:"phase"`
	OldDir    string          `json:"old_caroot"`
	OldSHA256 string          `json:"old_fingerprint_sha256"`
	NextDir   string          `json:"next_caroot"`
	NextSHA   string          `json:"next_fingerprint_sha256,omitempty"`
	ECDSA     bool            `json:"ecdsa"`
	Stores    []string        `json:"stores"`
	Verified  []trustLocation `json:"verified_stores,omitempty"`
}

type rotationOwner struct {
	OldDir    string `json:"old_caroot"`
	OldSHA256 string `json:"old_fingerprint_sha256"`
}

type rotationReport struct {
	rotationState
	ActiveDir string             `json:"active_caroot"`
	Trust     *publicTrustReport `json:"trust,omitempty"`
}

func (r rotationState) usesNext() bool {
	return r.Phase == "active" || r.Phase == "retiring" || r.Phase == "retired"
}

func loadRotation(dir string) (rotationState, error) {
	var state rotationState
	if err := readCAState(filepath.Join(dir, rotationStateName), &state); err != nil {
		return state, err
	}
	if state.Version != 1 || !filepath.IsAbs(state.OldDir) || !filepath.IsAbs(state.NextDir) || samePath(state.OldDir, state.NextDir) {
		return state, fmt.Errorf("invalid CA rotation paths or schema in %q", dir)
	}
	oldDir, err := resolvedPath(dir)
	if err != nil || !samePath(oldDir, state.OldDir) {
		return state, fmt.Errorf("rotation state does not belong to %q", dir)
	}
	for _, sha := range []string{state.OldSHA256, state.NextSHA} {
		if normalized, err := parseFingerprint(sha); (err != nil || normalized != sha) && (sha != "" || state.Phase != "preparing") {
			return state, fmt.Errorf("invalid CA fingerprint in rotation state in %q", dir)
		}
	}
	if state.OldSHA256 == "" || state.NextSHA == state.OldSHA256 || len(state.Stores) == 0 {
		return state, fmt.Errorf("invalid CA selection in rotation state in %q", dir)
	}
	switch state.Phase {
	case "preparing":
	case "prepared", "active", "retiring", "retired":
		if len(state.Verified) == 0 {
			return state, fmt.Errorf("rotation state has no verified trust store in %q", dir)
		}
	default:
		return state, fmt.Errorf("invalid rotation phase %q in %q", state.Phase, dir)
	}
	return state, nil
}

func activeCAROOT() (string, []string, error) {
	dir := getCAROOT()
	if dir == "" {
		return "", nil, fmt.Errorf("failed to find the default CA location, set CAROOT")
	}
	seen := make(map[string]bool)
	var rotationDirs []string
	for {
		state, err := loadRotation(dir)
		if errors.Is(err, os.ErrNotExist) {
			return dir, rotationDirs, nil
		}
		if err != nil {
			return "", nil, err
		}
		if seen[state.OldDir] {
			return "", nil, fmt.Errorf("cycle in CA rotation starting at %q", getCAROOT())
		}
		seen[state.OldDir] = true
		rotationDirs = append(rotationDirs, state.OldDir, state.NextDir)
		if !state.usesNext() {
			_, err := rotationCA(state.OldDir, state.OldSHA256, false, false)
			return dir, rotationDirs, err
		}
		if _, err := rotationCA(state.NextDir, state.NextSHA, false, false); err != nil {
			return "", nil, err
		}
		dir = state.NextDir
	}
}

func rotationCA(dir, expected string, signing, current bool) (*x509.Certificate, error) {
	m := &mkcert{CAROOT: dir}
	var found bool
	var err error
	if signing {
		signer, signingErr := m.loadSigningCA(false)
		found, err = signer != nil, signingErr
	} else {
		found, err = m.loadPublicCA(false)
	}
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("no CA certificate in %q", dir)
	}
	if expected != "" && fingerprint(m.caCert.Raw) != expected {
		return nil, fmt.Errorf("CA fingerprint changed in %q", dir)
	}
	if current {
		if err := checkPublicRoot(m.caCert, true); err != nil {
			return nil, fmt.Errorf("CA in %q: %w", dir, err)
		}
	}
	return m.caCert, nil
}

func (m *mkcert) runRotation(stdout io.Writer) error {
	report, actionErr := m.rotateCA()
	if report.Version == 0 {
		return actionErr
	}
	if m.jsonOutput {
		return errors.Join(actionErr, writeIssuanceJSON(stdout, report))
	}
	_, err := fmt.Fprintf(stdout, "CA rotation %s\nActive CAROOT: %s\n", report.Phase, report.ActiveDir)
	if err == nil && report.OldSHA256 != "" {
		_, err = fmt.Fprintf(stdout, "Old CA %s (%s)\nNext CA %s (%s)\n", report.OldSHA256, report.OldDir, report.NextSHA, report.NextDir)
	}
	if err == nil && report.Trust != nil {
		err = writePublicTrustReport(stdout, *report.Trust)
	}
	return errors.Join(actionErr, err)
}

func (m *mkcert) rotateCA() (rotationReport, error) {
	base := getCAROOT()
	if base == "" {
		return rotationReport{}, fmt.Errorf("set CAROOT to the current CA directory")
	}
	base, err := resolvedPath(base)
	if err != nil {
		return rotationReport{}, err
	}
	if m.rotateAction != "status" {
		if baseInfo, err := os.Stat(base); err != nil || !baseInfo.IsDir() {
			return rotationReport{}, fmt.Errorf("CAROOT %q must be an existing CA directory", base)
		}
		unlock, err := lockCAState(filepath.Join(base, rotationLockName))
		if err != nil {
			return rotationReport{}, err
		}
		defer unlock()
	}
	state, err := loadRotation(base)
	if errors.Is(err, os.ErrNotExist) {
		switch m.rotateAction {
		case "status":
			return rotationReport{rotationState: rotationState{Version: 1, OldDir: base, Phase: "idle"}, ActiveDir: base}, nil
		case "prepare":
			state, err = m.startRotation(base)
		default:
			return rotationReport{}, fmt.Errorf("no rotation in %q; run -rotate-ca prepare first", base)
		}
	}
	if err != nil {
		return rotationReport{}, err
	}
	report := rotationReport{rotationState: state, ActiveDir: state.OldDir}
	switch m.rotateAction {
	case "status":
	case "prepare":
		err = m.prepareRotation(&report)
	case "activate":
		err = switchRotation(&report.rotationState, true)
	case "rollback":
		err = switchRotation(&report.rotationState, false)
	case "retire":
		err = m.retireRotation(&report)
	}
	if report.usesNext() {
		report.ActiveDir = report.NextDir
	}
	return report, err
}

func (m *mkcert) startRotation(base string) (rotationState, error) {
	if m.nextCAROOT == "" {
		return rotationState{}, fmt.Errorf("a new rotation requires -next-caroot DIR")
	}
	next, err := resolvedPath(m.nextCAROOT)
	if err != nil {
		return rotationState{}, err
	}
	if samePath(base, next) {
		return rotationState{}, fmt.Errorf("the next CA requires a different directory")
	}
	entries, err := os.ReadDir(next)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return rotationState{}, err
	}
	if len(entries) != 0 {
		return rotationState{}, fmt.Errorf("the next CA directory %q must be empty", next)
	}
	old, err := rotationCA(base, "", true, false)
	if err != nil {
		return rotationState{}, err
	}
	selection, err := managedStoreSelection()
	if err != nil {
		return rotationState{}, err
	}
	if len(selection) == 0 {
		return rotationState{}, fmt.Errorf("select at least one trust store for the next CA")
	}
	state := rotationState{Version: 1, Phase: "preparing", OldDir: base, OldSHA256: fingerprint(old.Raw), NextDir: next, ECDSA: m.ecdsa}
	for store := range selection {
		state.Stores = append(state.Stores, store)
	}
	sort.Strings(state.Stores)
	return state, state.save()
}

func (state rotationState) save() error {
	return writeCAState(filepath.Join(state.OldDir, rotationStateName), state)
}

func (state *rotationState) setPhase(phase string) error {
	next := *state
	next.Phase = phase
	if err := next.save(); err != nil {
		return err
	}
	state.Phase = phase
	return nil
}

func (state rotationState) reserveNext() error {
	actual, err := resolvedPath(state.NextDir)
	if err != nil || !samePath(actual, state.NextDir) {
		return fmt.Errorf("the next CA directory %q changed location", state.NextDir)
	}
	unlock, err := lockCAState(filepath.Join(state.NextDir, rotationLockName))
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(state.NextDir, rotationOwnerName)
	expected := rotationOwner{state.OldDir, state.OldSHA256}
	var owner rotationOwner
	err = readCAState(path, &owner)
	if err == nil {
		if owner != expected {
			return fmt.Errorf("the next CA directory is reserved by another rotation")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(state.NextDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != rotationLockName {
			return fmt.Errorf("the next CA directory is no longer empty")
		}
	}
	return writeCAState(path, expected)
}

func (m *mkcert) prepareRotation(report *rotationReport) error {
	state := &report.rotationState
	if m.nextCAROOT != "" {
		next, err := resolvedPath(m.nextCAROOT)
		if err != nil || !samePath(next, state.NextDir) {
			return fmt.Errorf("resume using the existing next CA directory %q", state.NextDir)
		}
	}
	if m.ecdsa && !state.ECDSA {
		return fmt.Errorf("resume with the key algorithm selected when the rotation was started")
	}
	if state.Phase == "prepared" {
		return nil
	}
	if state.Phase != "preparing" {
		return fmt.Errorf("cannot prepare a rotation in phase %s", state.Phase)
	}
	old, err := rotationCA(state.OldDir, state.OldSHA256, false, true)
	if err != nil {
		return err
	}
	if err := state.reserveNext(); err != nil {
		return err
	}
	next := &mkcert{CAROOT: state.NextDir, ecdsa: state.ECDSA, recoverRotationCA: true}
	if state.NextSHA == "" {
		if _, err := next.loadSigningCA(true); err != nil {
			return err
		}
		state.NextSHA = fingerprint(next.caCert.Raw)
		if err := state.save(); err != nil {
			return err
		}
	}
	ca, err := rotationCA(state.NextDir, state.NextSHA, true, true)
	if err != nil {
		return err
	}
	selection, err := parseTrustStores(strings.Join(state.Stores, ","))
	if err != nil {
		return err
	}
	trust, err := changePublicTrust(state.NextSHA, ca, selection, false)
	report.Trust = &trust
	if err != nil {
		return err
	}
	for _, result := range trust.Stores {
		if result.Trusted != nil && *result.Trusted {
			state.Verified = append(state.Verified, trustLocation{result.Store, result.Path})
		}
	}
	if len(state.Verified) == 0 {
		return fmt.Errorf("the next CA was not verified in any selected trust store")
	}
	if err := state.verifyTrust(old); err != nil {
		return fmt.Errorf("verify old CA during overlap: %w", err)
	}
	return state.setPhase("prepared")
}

func (state rotationState) verifyTrust(ca *x509.Certificate) error {
	selection := make(trustSelection)
	for _, loc := range state.Verified {
		selection[loc.Store] = true
	}
	targets := make(map[trustLocation]trustTarget)
	for _, target := range managedTargets(ca, selection, true) {
		targets[target.publicLocation()] = target
	}
	for _, loc := range state.Verified {
		t, found := targets[loc]
		if !found {
			return fmt.Errorf("previously verified trust store %s %q is unavailable", loc.Store, loc.Path)
		}
		r := t.apply(checkTrust, true)
		if r.Trusted == nil || !*r.Trusted {
			return fmt.Errorf("%s", withTrustDetail(fmt.Sprintf("CA trust could not be verified in %s %q", loc.Store, loc.Path), r.Detail))
		}
	}
	return nil
}

func switchRotation(state *rotationState, activate bool) error {
	if (activate && state.Phase == "active") || (!activate && state.Phase == "prepared") {
		return nil
	}
	dir, sha, phase := state.OldDir, state.OldSHA256, "prepared"
	if activate {
		if state.Phase != "prepared" {
			return fmt.Errorf("activation requires a prepared rotation")
		}
		dir, sha, phase = state.NextDir, state.NextSHA, "active"
	} else if state.Phase != "active" {
		return fmt.Errorf("rollback is available between activation and retirement")
	}
	ca, err := rotationCA(dir, sha, true, true)
	if err != nil {
		return err
	}
	if err := state.verifyTrust(ca); err != nil {
		return err
	}
	return state.setPhase(phase)
}

func (m *mkcert) retireRotation(report *rotationReport) error {
	state := &report.rotationState
	expected, err := parseFingerprint(m.expectedSHA256)
	if err != nil || expected != state.OldSHA256 {
		return fmt.Errorf("retirement requires the recorded old CA fingerprint")
	}
	if state.Phase == "retired" {
		return nil
	}
	if state.Phase != "active" && state.Phase != "retiring" {
		return fmt.Errorf("activate the next CA and update its consumers before retirement")
	}
	old, err := rotationCA(state.OldDir, expected, false, false)
	if err != nil {
		return err
	}
	next, err := rotationCA(state.NextDir, state.NextSHA, true, true)
	if err != nil {
		return err
	}
	if err := state.verifyTrust(next); err != nil {
		return err
	}
	if err := state.setPhase("retiring"); err != nil {
		return err
	}
	trust, err := changePublicTrust(expected, nil, nil, false)
	report.Trust = &trust
	if err != nil {
		return err
	}
	// Retirement owns only recorded entries. Report visible old trust in
	// other locations so an existing administrator entry is not mistaken
	// for one that this command removed.
	processed := make(map[trustLocation]bool, len(trust.Stores))
	for _, row := range trust.Stores {
		processed[trustLocation{row.Store, row.Path}] = true
	}
	selection := make(trustSelection)
	for _, loc := range state.Verified {
		selection[loc.Store] = true
	}
	for _, target := range managedTargets(old, selection, true) {
		if processed[target.publicLocation()] {
			continue
		}
		result := target.apply(checkTrust, true)
		if (result.Trusted != nil && *result.Trusted) || (result.Registered != nil && *result.Registered) {
			result.State, result.Detail = "preserved", "no confirmed ownership for this old CA entry"
			report.Trust.Stores = append(report.Trust.Stores, publicTrustResult{trustResult: result, Scope: trustScope(target.store)})
		}
	}
	return state.setPhase("retired")
}
