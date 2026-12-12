package verification

import (
	"testing"
)

func TestParseTLSEndpoint(t *testing.T) {
	for input, want := range map[string]Endpoint{
		"localhost:443":     {"localhost:443", "localhost"},
		"bücher.test.:8443": {"xn--bcher-kva.test.:8443", "xn--bcher-kva.test"},
		"[::1]:443":         {"[::1]:443", "::1"},
		"[fe80::1%en0]:443": {"[fe80::1%en0]:443", "fe80::1"},
	} {
		if got, err := ParseEndpoint(input); err != nil || got != want {
			t.Fatalf("%s = %+v (%v), want %+v", input, got, err, want)
		}
	}
	for _, input := range []string{"https://localhost:443", "localhost", ":443", "localhost:0", "localhost:https",
		"localhost:65536", "localhost:0443/path", "*.test:443", "::1:443", "web..test:443"} {
		if got, err := ParseEndpoint(input); err == nil {
			t.Fatalf("accepted %q as %+v", input, got)
		}
	}
}
