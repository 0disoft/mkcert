package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunCLIContract(t *testing.T) {
	for _, tc := range []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string
	}{
		{"usage", nil, 0, "Usage of mkcert:", ""},
		{"version", []string{"-version"}, 0, "v3.3.0-test\n", ""},
		{"managed help", []string{"managed", "--help"}, 0, "Managed projects (v3):", ""},
		{"invalid flag", []string{"-unknown-flag"}, 2, "", "flag provided but not defined: -unknown-flag"},
		{"missing config", []string{"-verify-project", "-json"}, 1, "", "ERROR:"},
		{"invalid trust input", []string{"-internal-system-trust"}, 1, "", "x509:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			got := Run(tc.args, strings.NewReader("invalid"), &out, &errOut, "v3.3.0-test")
			matches := func(value, want string) bool {
				if want == "" {
					return value == ""
				}
				return strings.HasPrefix(value, want)
			}
			if got != tc.code || !matches(out.String(), tc.stdout) || !matches(errOut.String(), tc.stderr) {
				t.Fatalf("exit %d, stdout %q, stderr %q", got, out.String(), errOut.String())
			}
		})
	}
}
