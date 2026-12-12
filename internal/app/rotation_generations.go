package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"filippo.io/mkcert/internal/fileio"
)

type completedRotation struct {
	Generation int    `json:"generation"`
	OldDir     string `json:"old_caroot"`
	OldSHA256  string `json:"old_fingerprint_sha256"`
	NextDir    string `json:"next_caroot"`
	NextSHA    string `json:"next_fingerprint_sha256"`
}

func (state rotationState) stateDir() string {
	if state.Version == 2 {
		return state.BaseDir
	}
	return state.OldDir
}

func (state rotationState) activeGeneration() (dir, sha string) {
	if state.usesNext() {
		return state.NextDir, state.NextSHA
	}
	return state.OldDir, state.OldSHA256
}

func newRotationReport(state rotationState) rotationReport {
	active, _ := state.activeGeneration()
	return rotationReport{rotationState: state, ActiveDir: active}
}

func (state rotationState) completedGeneration() completedRotation {
	return completedRotation{state.Generation, state.OldDir, state.OldSHA256, state.NextDir, state.NextSHA}
}

func (state rotationState) generationDirs() []string {
	if state.Version == 0 {
		return nil
	}
	dirs := make([]string, 0, len(state.History)+2)
	for _, generation := range state.History {
		dirs = append(dirs, generation.OldDir)
	}
	return append(dirs, state.OldDir, state.NextDir)
}

func (state rotationState) validateGenerations() error {
	switch state.Version {
	case 1:
		if state.BaseDir == "" && state.Generation == 0 && state.Revision == 0 && len(state.History) == 0 && state.RetirementScope == "" {
			return nil
		}
		return fmt.Errorf("legacy CA rotation contains generation data")
	case 2:
	default:
		return fmt.Errorf("unsupported CA rotation schema %d", state.Version)
	}
	if !filepath.IsAbs(state.BaseDir) || state.Generation != len(state.History)+1 || state.Revision == 0 {
		return fmt.Errorf("invalid CA rotation generation in %q", state.BaseDir)
	}
	if state.RetirementScope != "" {
		if scope, err := parseFingerprint(state.RetirementScope); err != nil || scope != state.RetirementScope ||
			(state.Phase != "retiring" && state.Phase != "retired") {
			return fmt.Errorf("invalid CA rotation retirement scope in %q", state.BaseDir)
		}
	}
	previousDir, previousSHA := state.BaseDir, ""
	seen := []string{previousDir}
	for i, generation := range state.History {
		if generation.Generation != i+1 || !fileio.SamePath(generation.OldDir, previousDir) ||
			(previousSHA != "" && generation.OldSHA256 != previousSHA) || !filepath.IsAbs(generation.NextDir) ||
			generation.OldSHA256 == generation.NextSHA || slices.ContainsFunc(seen, func(dir string) bool { return fileio.SamePath(dir, generation.NextDir) }) {
			return fmt.Errorf("invalid completed CA rotation generation %d", i+1)
		}
		for _, sha := range []string{generation.OldSHA256, generation.NextSHA} {
			if normalized, err := parseFingerprint(sha); err != nil || normalized != sha {
				return fmt.Errorf("invalid CA fingerprint in completed generation %d", i+1)
			}
		}
		previousDir, previousSHA = generation.NextDir, generation.NextSHA
		seen = append(seen, previousDir)
	}
	if !fileio.SamePath(state.OldDir, previousDir) || (previousSHA != "" && state.OldSHA256 != previousSHA) ||
		slices.ContainsFunc(seen, func(dir string) bool { return fileio.SamePath(dir, state.NextDir) }) {
		return fmt.Errorf("current CA rotation does not follow its generation history")
	}
	return nil
}

func verifyRotationBase(base string) error {
	if err := rejectManagedCAROOT(base); err != nil {
		return err
	}
	seen := []string{base}
	for dir := base; ; {
		var owner rotationOwner
		if err := readCAState(filepath.Join(dir, rotationOwnerName), &owner); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if owner.BaseDir != "" {
			return fmt.Errorf("this CA belongs to a rotation managed from CAROOT %q", owner.BaseDir)
		}
		// Legacy owner records point at the predecessor rather than the base.
		// Follow them to recognize a migrated generation without rewriting them.
		parent := owner.OldDir
		if !filepath.IsAbs(parent) || slices.ContainsFunc(seen, func(path string) bool { return fileio.SamePath(path, parent) }) {
			return fmt.Errorf("invalid legacy CA owner in %q", dir)
		}
		state, err := loadRotation(parent)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && state.Version == 2 && slices.ContainsFunc(state.generationDirs(), func(path string) bool { return fileio.SamePath(path, base) }) {
			return fmt.Errorf("this CA belongs to a rotation managed from CAROOT %q", state.BaseDir)
		}
		seen = append(seen, parent)
		dir = parent
	}
}

// The caller owns the base lock. Lock each successor until the single write
// at the base has committed the migration.
func migrateRotation(base string, state rotationState) (rotationState, error) {
	if state.Version == 2 {
		return state, nil
	}
	var history []completedRotation
	seen := []string{base}
	for {
		next, err := fileio.ResolvedPath(state.NextDir)
		if err != nil || !fileio.SamePath(next, state.NextDir) || slices.ContainsFunc(seen, func(dir string) bool { return fileio.SamePath(dir, next) }) {
			return state, fmt.Errorf("invalid successor CA directory in legacy rotation %q", state.OldDir)
		}
		if _, err := os.Stat(next); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return state, err
		}
		unlock, err := lockCAState(filepath.Join(next, rotationLockName))
		if err != nil {
			return state, err
		}
		defer unlock()
		successor, err := loadRotation(next)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return state, err
		}
		if state.Phase != "retired" || successor.Version != 1 || successor.Phase != "retired" || successor.OldSHA256 != state.NextSHA {
			return state, fmt.Errorf("finish the legacy rotation in %q before migrating the chain from %q", next, base)
		}
		state.Generation = len(history) + 1
		history = append(history, state.completedGeneration())
		seen = append(seen, next)
		state = successor
	}
	state.Version, state.BaseDir = 2, base
	state.Generation, state.Revision, state.History = len(history)+1, 1, history
	if err := state.validateGenerations(); err != nil {
		return state, err
	}
	active, sha := state.activeGeneration()
	if _, err := rotationCA(active, sha, false, false); err != nil {
		return state, err
	}
	return state, state.save()
}
