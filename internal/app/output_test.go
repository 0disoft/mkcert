package app

import (
	"bytes"
	"crypto/tls"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"filippo.io/mkcert/internal/fileio"
)

func TestConcurrentOrdinaryPEMIssuanceKeepsMatchingPair(t *testing.T) {
	dir, caDir := setupIssuance(t)
	if _, err := (&mkcert{CAROOT: caDir, ecdsa: true}).loadPublicCA(true); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	// Run 48 issuances as pairs so each lock waiter contends with one publisher.
	const workers, rounds = 2, 24
	var previousCertificate []byte
	for round := 0; round < rounds; round++ {
		var pending sync.WaitGroup
		var ready sync.WaitGroup
		ready.Add(workers)
		errs := make(chan error, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			pending.Go(func() {
				ready.Done()
				<-start
				m := &mkcert{ecdsa: true, certFile: cert, keyFile: key}
				errs <- m.run(commandIssue, []string{"localhost"})
			})
		}
		ready.Wait()
		close(start)
		pending.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			t.Fatalf("round %d: %v", round+1, err)
		}
		if bytes.Equal(pair.Certificate[0], previousCertificate) {
			t.Fatalf("round %d: ordinary issuance kept the previous certificate", round+1)
		}
		previousCertificate = pair.Certificate[0]
	}
}

func TestSingleOutputUsesTheValidatedDirectory(t *testing.T) {
	dir, caDir := setupIssuance(t)
	actual := filepath.Join(dir, "destination")
	if err := os.Mkdir(actual, 0700); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "alias")
	if err := os.Symlink(actual, linked); err != nil {
		if runtime.GOOS == "windows" && os.IsPermission(err) {
			t.Skipf("creating directory links requires Windows developer mode or privilege: %v", err)
		}
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(actual)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cfg  mkcert
		want string
	}{
		{"CSR", mkcert{csrPath: filepath.Join(dir, "request.csr"), certFile: filepath.Join(linked, "leaf.pem")}, "leaf.pem"},
		{"PKCS12", mkcert{pkcs12: true, p12File: filepath.Join(linked, "bundle.p12")}, "bundle.p12"},
		{"combined PEM", mkcert{certFile: filepath.Join(linked, "combined.pem"), keyFile: filepath.Join(linked, "combined.pem")}, "combined.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.CAROOT = caDir
			out, err := tc.cfg.planCertificateOutput([]string{"localhost"})
			paths := out.paths()
			want := filepath.Join(resolved, tc.want)
			if err != nil || len(paths) != 1 || !fileio.SamePath(paths[0], want) {
				t.Fatalf("output paths = %v, error = %v; want %q", paths, err, want)
			}
		})
	}
}
