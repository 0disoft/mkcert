package app

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
)

// caSelection is the issuing generation observed by one command. A CA without
// rotation state is loaded lazily so read-only commands keep their own missing
// CA behavior and issuance can still initialize an empty CAROOT.
type caSelection struct {
	baseDir       string
	dir           string
	protectedDirs []string
	rotations     []rotationState
	certificate   *x509.Certificate
}

func resolveActiveCA(base string) (caSelection, error) {
	if base == "" {
		return caSelection{}, fmt.Errorf("failed to find the default CA location, set CAROOT")
	}
	selected := caSelection{baseDir: base, dir: base}
	seen := make(map[string]bool)
	for {
		if err := rejectManagedCAROOT(selected.dir); err != nil {
			return caSelection{}, err
		}
		state, err := loadRotation(selected.dir)
		if errors.Is(err, os.ErrNotExist) {
			return selected, nil
		}
		if err != nil {
			return caSelection{}, err
		}
		if seen[state.stateDir()] {
			return caSelection{}, fmt.Errorf("cycle in CA rotation starting at %q", base)
		}
		seen[state.stateDir()] = true
		selected.rotations = append(selected.rotations, state)
		selected.protectedDirs = append(selected.protectedDirs, state.generationDirs()...)
		dir, sha := state.activeGeneration()
		if selected.certificate != nil && fileio.SamePath(selected.dir, dir) {
			if certificate.Fingerprint(selected.certificate.Raw) != sha {
				return caSelection{}, fmt.Errorf("CA fingerprint changed in %q", dir)
			}
		} else {
			selected.certificate, err = rotationCA(dir, sha, false, false)
			if err != nil {
				return caSelection{}, err
			}
		}
		if state.Version == 2 || state.usesNext() {
			selected.dir = dir
		}
		if state.Version == 2 || !state.usesNext() {
			return selected, nil
		}
	}
}

func (m *mkcert) selectCA() error {
	selected, err := resolveActiveCA(getCAROOT())
	if err != nil {
		return err
	}
	m.issuer = selected
	m.CAROOT, m.rotationDirs, m.caCert = selected.dir, selected.protectedDirs, selected.certificate
	return nil
}

func (m *mkcert) loadCommandCA(create bool) (bool, error) {
	if m.issuer.certificate != nil {
		m.caCert = m.issuer.certificate
		return true, nil
	}
	found, err := m.loadPublicCA(create)
	if found && m.issuer.baseDir != "" {
		m.issuer.certificate = m.caCert
	}
	return found, err
}

// Hold the same rotation locks as the rotation commands while editing trust.
// A legacy chain can still be extended from its terminal directory.
func (selected caSelection) withCurrentIssuer(cert *x509.Certificate, use func() error) error {
	locks := make([]string, 0, len(selected.rotations)+1)
	for _, state := range selected.rotations {
		locks = append(locks, state.stateDir())
	}
	if len(selected.rotations) == 0 {
		locks = append(locks, selected.dir)
	} else if terminal := selected.rotations[len(selected.rotations)-1]; terminal.Version == 1 && terminal.usesNext() {
		locks = append(locks, terminal.NextDir)
	}
	for _, dir := range locks {
		unlock, err := lockCAState(filepath.Join(dir, rotationLockName))
		if err != nil {
			return err
		}
		defer unlock()
	}

	current, err := resolveActiveCA(selected.baseDir)
	if err != nil {
		return err
	}
	if !fileio.SamePath(current.dir, selected.dir) || !reflect.DeepEqual(current.rotations, selected.rotations) {
		return fmt.Errorf("CA rotation changed before updating trust; rerun the command")
	}
	if current.certificate == nil {
		if _, err := rotationCA(current.dir, certificate.Fingerprint(cert.Raw), false, false); err != nil {
			return err
		}
	} else if certificate.Fingerprint(current.certificate.Raw) != certificate.Fingerprint(cert.Raw) {
		return fmt.Errorf("CA fingerprint changed in %q", current.dir)
	}
	return use()
}
