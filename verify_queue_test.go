package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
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
			go func() {
				for {
					conn, err := stall.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						_, _ = io.Copy(io.Discard, conn) // Accept TCP and withhold the TLS reply.
					}()
				}
			}()
			epoch := time.Now()
			var began, firstHealthy atomic.Int64
			healthy := f.serve(t, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				firstHealthy.CompareAndSwap(0, time.Since(epoch).Nanoseconds()-began.Load())
				return &f.server, nil
			}}, func(http.ResponseWriter, *http.Request) {})
			pending := make([]pendingProjectTLSCheck, total)
			results := make([]tlsVerificationResult, total)
			for i := range pending {
				address := healthy.Listener.Addr().String()
				if i < projectTLSWorkers {
					address = stall.Addr().String()
				}
				pending[i] = pendingProjectTLSCheck{endpoint: tlsEndpoint{address: address, name: "localhost"}, resultIndex: i}
				results[i] = tlsVerificationResult{Status: "failed", ProjectSHA256: fingerprint(f.server.Certificate[0])}
			}
			const timeout = 1500 * time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			began.Store(time.Since(epoch).Nanoseconds())
			verifyProjectTLSChecks(ctx, roots, pending, results, true)
			first := time.Duration(firstHealthy.Load())
			completed := 0
			for _, result := range results[projectTLSWorkers:] {
				if result.Status == "verified" {
					completed++
				}
			}
			t.Logf("endpoints=%d first healthy TLS attempt=%s (zero means unstarted) healthy verified=%d/%d",
				total, first.Round(time.Millisecond), completed, total-projectTLSWorkers)
			if first <= 0 || first >= timeout || completed != total-projectTLSWorkers {
				t.Fatalf("healthy endpoints did not receive a first attempt before the deadline")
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
