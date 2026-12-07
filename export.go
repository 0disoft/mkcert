package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

type caExportEntry struct {
	SHA256 string `json:"fingerprint_sha256"`
	Active bool   `json:"active"`
}

type caExportReport struct {
	SchemaVersion int             `json:"schema_version"`
	Phase         string          `json:"rotation_phase,omitempty"`
	CertFile      string          `json:"cert_file,omitempty"`
	Certificates  []caExportEntry `json:"certificates"`
	PEM           string          `json:"pem,omitempty"`
}

func (m *mkcert) exportCA(stdout io.Writer) error {
	report := caExportReport{SchemaVersion: 1}
	if m.certFile != "" {
		paths, err := m.validateOutputPaths([]string{m.certFile})
		if err != nil {
			return err
		}
		report.CertFile = paths[0]
	}

	found, err := m.loadPublicCA(false)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("no local CA certificate found in CAROOT; run mkcert -install to create one")
	}

	certs := []*x509.Certificate{m.caCert}
	if m.exportOverlap {
		other, phase, err := m.overlapCA()
		if err != nil {
			return err
		}
		report.Phase = phase
		if other != nil {
			certs = append(certs, other)
		}
	}

	var data bytes.Buffer
	for i, cert := range certs {
		// Encode only parsed public certificates, even if an input includes
		// other PEM blocks.
		if err := pem.Encode(&data, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return err
		}
		report.Certificates = append(report.Certificates, caExportEntry{SHA256: fingerprint(cert.Raw), Active: i == 0})
	}
	if report.CertFile != "" {
		if err := writeFiles([]outputFile{{path: report.CertFile, data: data.Bytes(), mode: 0644}}); err != nil {
			return err
		}
	} else if m.jsonOutput {
		report.PEM = data.String()
	} else {
		_, err := data.WriteTo(stdout)
		return err
	}
	if m.jsonOutput {
		return writeIssuanceJSON(stdout, report)
	}
	return nil
}

func (m *mkcert) overlapCA() (*x509.Certificate, string, error) {
	state, err := loadRotation(getCAROOT())
	if errors.Is(err, os.ErrNotExist) {
		return nil, "idle", nil
	}
	if err != nil {
		return nil, "", err
	}
	if state.Phase != "prepared" && state.Phase != "active" {
		return nil, state.Phase, nil
	}

	activeDir, activeSHA := state.OldDir, state.OldSHA256
	otherDir, otherSHA := state.NextDir, state.NextSHA
	if state.usesNext() {
		activeDir, otherDir = otherDir, activeDir
		activeSHA, otherSHA = otherSHA, activeSHA
	}
	resolved, err := resolvedPath(m.CAROOT)
	if err != nil {
		return nil, state.Phase, err
	}
	if !samePath(resolved, activeDir) || fingerprint(m.caCert.Raw) != activeSHA {
		return nil, state.Phase, fmt.Errorf("active CA does not match this rotation; use the original CAROOT for the rotation you are exporting")
	}
	if err := checkPublicRoot(m.caCert, true); err != nil {
		return nil, state.Phase, fmt.Errorf("active CA: %w", err)
	}
	other, err := rotationCA(otherDir, otherSHA, false, true)
	return other, state.Phase, err
}
