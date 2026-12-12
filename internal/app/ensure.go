package app

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/truststore"
)

type ensureReport struct {
	SchemaVersion int       `json:"schema_version"`
	Action        string    `json:"action"`
	CertFile      string    `json:"cert_file"`
	KeyFile       string    `json:"key_file"`
	NotAfter      time.Time `json:"not_after"`
}

func (m *mkcert) ensureCertificate(tpl *x509.Certificate, out certificateOutput, selection truststore.Selection, stdout io.Writer) error {
	session := issuanceSession{root: m, selection: selection}
	decision, err := session.ensurePair(issuanceSpec{template: *tpl, days: m.days, ecdsa: m.ecdsa}, out)
	if err != nil {
		return err
	}
	action := "created"
	switch decision.action {
	case "reuse":
		if m.installMode {
			if err := m.reportTrust(selection, truststore.Install); err != nil {
				return err
			}
		}
		action = "reused"
	case "renew":
		action = "renewed"
	}
	report := ensureReport{SchemaVersion: 1, Action: action, CertFile: out.file, KeyFile: out.keyFile, NotAfter: *decision.notAfter}
	if m.jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	log.Printf("Certificate and key %s at %q and %q (expires %s)", report.Action, report.CertFile,
		report.KeyFile, report.NotAfter.Format(time.RFC3339))
	return nil
}

type issuanceSpec struct {
	template x509.Certificate
	days     int
	ecdsa    bool
}

type issuanceSession struct {
	root          *mkcert
	selection     truststore.Selection
	project       bool
	ca            *x509.Certificate
	roots         *x509.CertPool
	publicChecked bool
	publicErr     error
	signer        crypto.Signer
	trustPrepared bool
}

func (s *issuanceSession) publicCA(create bool) (*x509.Certificate, error) {
	if !s.publicChecked || (create && s.ca == nil && s.publicErr == nil) {
		found, err := s.root.loadCommandCA(create)
		s.publicChecked, s.publicErr = true, err
		s.roots = nil
		if found {
			s.ca = s.root.caCert
		}
	}
	return s.ca, s.publicErr
}

func (s *issuanceSession) verificationRoots() *x509.CertPool {
	if s.roots == nil {
		s.roots = x509.NewCertPool()
		s.roots.AddCert(s.ca)
	}
	return s.roots
}

func (s *issuanceSession) prepareSigning() (crypto.Signer, error) {
	if s.signer == nil {
		signer, err := s.root.loadCAKey()
		if err != nil {
			return nil, err
		}
		s.signer = signer
	}
	if !s.trustPrepared {
		if s.project {
			s.root.warnIfUntrusted(s.selection)
		} else if err := s.root.prepareTrust(s.selection); err != nil {
			return nil, err
		}
		s.trustPrepared = true
	}
	return s.signer, nil
}

func (s *issuanceSession) ensurePair(spec issuanceSpec, out certificateOutput) (pairDecision, error) {
	paths, err := s.root.inspectPairPaths(out, s.project)
	if err != nil {
		return pairDecision{}, err
	}
	pair, err := readExistingPair(paths)
	if err != nil {
		return pairDecision{}, err
	}
	if pair.leaf != nil {
		decision, err := s.assessPair(pair, &spec, false)
		if err != nil || decision.action == "reuse" {
			return decision, err
		}
	}

	unlock, err := fileio.LockPEMPair(paths)
	if err != nil {
		return pairDecision{}, err
	}
	defer unlock()
	if s.project {
		if _, err := s.root.inspectPairPaths(out, true); err != nil {
			return pairDecision{}, err
		}
	} else if s.root.issuer.certificate == nil {
		// An unrotated CA may have been initialized while waiting for the lock.
		s.ca, s.publicChecked = nil, false
	}
	// Another process might have issued while we waited for the locks.
	pair, err = readExistingPair(paths)
	if err != nil {
		return pairDecision{}, err
	}
	decision, err := s.assessPair(pair, &spec, true)
	if err != nil || decision.action == "reuse" {
		return decision, err
	}
	signer, err := s.prepareSigning()
	if err != nil {
		decision.reason = "signing_unavailable"
		return decision, err
	}
	out.file, out.keyFile = paths[0], paths[1]
	files, err := signedCertificateFiles(out, &spec.template, s.ca, signer, spec.ecdsa)
	if err == nil {
		err = fileio.WritePEMPair(files, false)
	}
	if err != nil {
		decision.reason = "issuance_failed"
		return decision, err
	}
	return decision, nil
}

type existingPair struct {
	leaf   *x509.Certificate
	reason string
}

func readExistingPair(paths []string) (existingPair, error) {
	pair, reason, err := readPEMPair(paths)
	return existingPair{leaf: pair.Leaf, reason: reason}, err
}

func readPEMPair(paths []string) (tls.Certificate, string, error) {
	var data [2][]byte
	var found [2]bool
	for i, path := range paths {
		content, err := readBoundedRegularFile(path, maxPEMInputSize)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("read existing PEM %q: %w", path, err)
		}
		block, rest := pem.Decode(bytes.TrimSpace(content))
		if block != nil && len(bytes.TrimSpace(rest)) == 0 {
			data[i] = content
		}
		found[i] = true
	}
	switch {
	case !found[0] && !found[1]:
		return tls.Certificate{}, "pair_missing", nil
	case !found[0] || !found[1]:
		return tls.Certificate{}, "pair_incomplete", nil
	case data[0] == nil || data[1] == nil:
		return tls.Certificate{}, "pair_invalid", nil
	}
	pair, err := tls.X509KeyPair(data[0], data[1])
	if err != nil {
		return tls.Certificate{}, "pair_invalid", nil
	}
	if pair.Leaf == nil {
		// GODEBUG can disable tls.X509KeyPair's parsed certificate result.
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, "pair_invalid", nil
		}
	}
	return pair, "", nil
}
