package truststore

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"filippo.io/mkcert/internal/certificate"
)

// Authority carries only the public certificate and trust-store policy.
type Authority struct {
	Certificate    *x509.Certificate
	Managed        bool
	RepairMacTrust bool
}

type Selection map[string]bool

func ParseStores(value string) (Selection, error) {
	switch strings.TrimSpace(value) {
	case "":
		return Selection{"system": true, "nss": true, "java": true}, nil
	case "none":
		return Selection{}, nil
	}
	stores := make(Selection)
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		switch name {
		case "system", "nss", "java":
			stores[name] = true
		default:
			return nil, fmt.Errorf("invalid TRUST_STORES entry %q (use system, nss, java, or none by itself)", name)
		}
	}
	return stores, nil
}

type Action string

const (
	Check     Action = "status"
	Install   Action = "install"
	Uninstall Action = "uninstall"
)

type Target struct {
	Store, Path, Verification string
	Unsupported, Unavailable  string
	Reason                    DiagnosisCode
	Inspect                   func() (State, error)
	Install, Remove           func() error
	InstallNew                func() (bool, error)
}

type State struct {
	Registered, Trusted bool
	Detail              string
	Reason              DiagnosisCode
	RepairNeeded        bool
}

type Result struct {
	Store        string        `json:"store"`
	Path         string        `json:"path,omitempty"`
	State        string        `json:"state"`
	Registered   *bool         `json:"registered"`
	Trusted      *bool         `json:"trusted"`
	Verification string        `json:"verification,omitempty"`
	Detail       string        `json:"detail,omitempty"`
	Reason       DiagnosisCode `json:"-"`
}

func (t Target) Apply(action Action, hasCA bool) Result {
	r := Result{Store: t.Store, Path: t.Path, Verification: t.Verification, Reason: t.Reason}
	switch {
	case t.Unsupported != "":
		r.State, r.Detail = "not_applicable", t.Unsupported
		return r
	case t.Unavailable != "":
		r.State, r.Detail = "error", t.Unavailable
		return r
	case !hasCA:
		r.State = "no_ca"
		return r
	}

	before, err := t.Inspect()
	if err != nil {
		r.State, r.Detail = "error", err.Error()
		r.Reason = inspectionFailure(err)
		return r
	}
	r.Reason = before.Reason
	r.Registered, r.Trusted, r.Detail = &before.Registered, &before.Trusted, before.Detail
	switch action {
	case Check:
		switch {
		case before.Trusted:
			r.State = "trusted"
		case before.Registered:
			r.State = "registered"
		default:
			r.State = "not_registered"
		}
		return r
	case Install:
		if before.Trusted && !before.RepairNeeded {
			r.State = "already_trusted"
			return r
		}
		err = t.Install()
	case Uninstall:
		if !before.Registered {
			r.State = "already_absent"
			return r
		}
		err = t.Remove()
	}

	// Even a failed command may have changed a store.
	r.Registered, r.Trusted, r.Detail = nil, nil, ""
	after, verifyErr := t.Inspect()
	if verifyErr == nil {
		r.Registered, r.Trusted, r.Detail = &after.Registered, &after.Trusted, after.Detail
	}
	if err = errors.Join(err, verifyErr); err != nil {
		r.State, r.Detail = "error", err.Error()
		return r
	}
	switch {
	case action == Install && (!after.Trusted || after.RepairNeeded):
		r.State, r.Detail = "error", WithDetail("CA did not pass trust verification after installation", after.Detail)
	case action == Uninstall && after.Registered:
		r.State, r.Detail = "error", "CA is still registered after removal"
	case action == Uninstall:
		r.State = "removed"
	case action == Install:
		r.State = "installed"
	}
	return r
}

func WithDetail(message, detail string) string {
	if detail != "" {
		return message + ": " + detail
	}
	return message
}

func (m *Authority) ForEach(selection Selection, includeInactive bool, visit func(Target)) {
	if selection["system"] {
		visit(m.platformTarget())
	}
	if selection["nss"] {
		for _, target := range m.nssTargets(includeInactive) {
			visit(target)
		}
	}
	if selection["java"] {
		visit(m.javaTarget())
	}
}

func InspectTargets(targets []Target, hasCA bool) []Result {
	results := make([]Result, len(targets))
	if !hasCA || len(targets) < 2 {
		for i, target := range targets {
			results[i] = target.Apply(Check, hasCA)
		}
		return results
	}

	// The stores are independent for read-only checks. Limit concurrent
	// subprocesses and write results in the same order as store discovery.
	const parallelChecks = 4
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(parallelChecks, len(targets)) {
		workers.Go(func() {
			for i := range jobs {
				results[i] = targets[i].Apply(Check, hasCA)
			}
		})
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	return results
}

func pemContainsCertificate(data []byte, sha256 string) bool {
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" && certificate.Fingerprint(block.Bytes) == sha256 {
			return true
		}
		data = rest
	}
	return false
}

func (m *Authority) systemTrust(registered bool) (State, error) {
	s := State{Registered: registered}
	_, err := m.Certificate.Verify(x509.VerifyOptions{})
	switch {
	case err == nil:
		s.Trusted = true
	case errors.As(err, new(x509.UnknownAuthorityError)), errors.As(err, new(x509.CertificateInvalidError)):
		s.Detail = err.Error()
	default:
		return s, fmt.Errorf("verify system trust: %w", err)
	}
	return s, nil
}

func VerifySystemTrustInput(r io.Reader, w io.Writer) error {
	der, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	s, err := (&Authority{Certificate: cert}).systemTrust(false)
	if err != nil {
		return err
	}
	if s.Trusted {
		_, err = fmt.Fprintln(w, "trusted")
	} else {
		_, err = fmt.Fprintln(w, s.Detail)
	}
	return err
}

func withPublicCA(der []byte, use func(string) error) error {
	f, err := os.CreateTemp("", "mkcert-public-ca-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	// The certificate is public. Linux's copy into a system anchor directory
	// must be readable by unprivileged clients.
	if err := os.Chmod(f.Name(), 0644); err != nil {
		return err
	}
	return use(f.Name())
}
func (m *Authority) caUniqueName() string {
	if m.Managed {
		return managedTrustAlias(m.Certificate)
	}
	return "mkcert development CA " + m.Certificate.SerialNumber.String()
}

func managedTrustAlias(ca *x509.Certificate) string {
	return "mkcert-public-" + certificate.Fingerprint(ca.Raw)
}

func Failures(results []Result) error {
	var failed []string
	for _, r := range results {
		if r.State == "error" {
			name := r.Store
			if r.Path != "" {
				name += " (" + r.Path + ")"
			}
			failed = append(failed, name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("trust store checks or changes failed for %s", strings.Join(failed, ", "))
	}
	return nil
}

type Location struct {
	Store string `json:"store"`
	Path  string `json:"path"`
}

func (t Target) PublicLocation() Location {
	return Location{Store: t.Store, Path: t.Path}
}
