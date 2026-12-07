package main

import (
	"crypto/tls"
	"path/filepath"
	"sync"
	"testing"
)

func TestConcurrentOrdinaryPEMIssuanceKeepsMatchingPair(t *testing.T) {
	dir, caDir := setupIssuance(t)
	if _, err := (&mkcert{CAROOT: caDir, ecdsa: true}).loadCA(true, false); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	const workers = 12
	for round := 0; round < 4; round++ {
		var pending sync.WaitGroup
		errs := make(chan error, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			pending.Go(func() {
				<-start
				m := &mkcert{ecdsa: true, certFile: cert, keyFile: key}
				errs <- m.run([]string{"localhost"})
			})
		}
		close(start)
		pending.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			t.Fatalf("round %d: %v", round+1, err)
		}
	}
}
