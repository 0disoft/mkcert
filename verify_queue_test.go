package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProjectWaitFirstAttemptsWithStalledPeers(t *testing.T) {
	f := makeMTLSFixture(t)
	roots := x509.NewCertPool()
	roots.AddCert(f.root)
	for _, total := range []int{8, 32} {
		t.Run(fmt.Sprint(total), func(t *testing.T) {
			stall, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer stall.Close()
			released := make(chan struct{})
			release := sync.OnceFunc(func() { close(released) })
			defer release()
			go func() {
				for {
					conn, err := stall.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						<-released // Withhold TLS replies until every healthy peer reaches its handshake.
					}()
				}
			}()
			healthyPeers := total - projectTLSWorkers
			var healthyStarted atomic.Int32
			pending := make([]pendingProjectTLSCheck, total)
			results := make([]tlsVerificationResult, total)
			for i := range pending {
				address := stall.Addr().String()
				if i >= projectTLSWorkers {
					arrived := sync.OnceFunc(func() {
						if int(healthyStarted.Add(1)) == healthyPeers {
							release()
						}
					})
					peer := f.serve(t, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
						arrived()
						return &f.server, nil
					}}, func(http.ResponseWriter, *http.Request) {})
					address = peer.Listener.Addr().String()
				}
				pending[i] = pendingProjectTLSCheck{endpoint: tlsEndpoint{address: address, name: "localhost"}, resultIndex: i}
				results[i] = tlsVerificationResult{Status: "failed", ProjectSHA256: fingerprint(f.server.Certificate[0])}
			}
			// This is a hang guard. The stalled peers stay blocked even if
			// healthy TLS handshakes take longer on a busy runner.
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			verifyProjectTLSChecks(ctx, roots, pending, results, true)
			if started := int(healthyStarted.Load()); started != healthyPeers {
				t.Fatalf("%d of %d healthy peers reached TLS while the other peers were stalled", started, healthyPeers)
			}
			for i, result := range results {
				if wantVerified := i >= projectTLSWorkers; (result.Status == "verified") != wantVerified || result.Attempts == 0 {
					t.Fatalf("peer %d did not receive its expected TLS result: %+v", i, result)
				}
			}
		})
	}
}

func TestProjectWaitUsesRemainingTimeForSlowHandshake(t *testing.T) {
	f := makeMTLSFixture(t)
	roots := x509.NewCertPool()
	roots.AddCert(f.root)
	healthy := f.serve(t, &tls.Config{}, func(http.ResponseWriter, *http.Request) {})
	slow := f.serve(t, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		time.Sleep(700 * time.Millisecond)
		return &f.server, nil
	}}, func(http.ResponseWriter, *http.Request) {})
	pending := make([]pendingProjectTLSCheck, projectTLSWorkers+1)
	results := make([]tlsVerificationResult, len(pending))
	for i := range pending {
		address := healthy.Listener.Addr().String()
		if i == 0 {
			address = slow.Listener.Addr().String()
		}
		pending[i] = pendingProjectTLSCheck{endpoint: tlsEndpoint{address: address, name: "localhost"}, resultIndex: i}
		results[i] = tlsVerificationResult{Status: "failed", ProjectSHA256: fingerprint(f.server.Certificate[0])}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
	defer cancel()
	verifyProjectTLSChecks(ctx, roots, pending, results, true)
	if result := results[0]; result.Status != "verified" || result.Attempts != 2 {
		t.Fatalf("slow endpoint did not finish within the remaining time: %+v", result)
	}
}
