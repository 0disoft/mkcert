package truststore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"howett.net/plist"
)

func TestReadAdminTrustSettings(t *testing.T) {
	const export = `cat > "$4" <<'PLIST'
<plist version="1.0"><dict>
<key>trustVersion</key><integer>1</integer>
<key>trustList</key><dict><key>hash</key><dict/></dict>
</dict></plist>
PLIST
`
	for _, tc := range []struct {
		name, script string
		timeout      time.Duration
		policy       macPolicy
		reason       DiagnosisCode
	}{
		{"export", export, 5 * time.Second, macPolicyDefault, ""},
		{"no settings", "echo 'No Trust Settings were found' >&2; exit 1", 5 * time.Second, macPolicyAbsent, ""},
		{"permission denied", "echo 'Permission denied' >&2; exit 1", 5 * time.Second, macPolicyAbsent, DiagnosisPermission},
		{"timeout", "echo 'No Trust Settings were found' >&2; exec sleep 60", 250 * time.Millisecond, macPolicyAbsent, DiagnosisTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tool := filepath.Join(t.TempDir(), "security")
			if err := os.WriteFile(tool, []byte("#!/bin/sh\nset -eu\n"+tc.script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			exports := t.TempDir()
			t.Setenv("TMPDIR", exports)
			settings, err := readAdminTrustSettings(tool, tc.timeout)
			if tc.reason == "" {
				if err != nil || settings.policy("hash") != tc.policy {
					t.Fatalf("policy = %v, error = %v, want policy %v", settings.policy("hash"), err, tc.policy)
				}
			} else if err == nil || inspectionFailure(err) != tc.reason {
				t.Fatalf("error = %v, want reason %s", err, tc.reason)
			}
			entries, err := os.ReadDir(exports)
			if err != nil || len(entries) != 0 {
				t.Fatalf("temporary exports were not cleaned up: %v, %v", entries, err)
			}
		})
	}
}

func TestMacTrustPolicyClassification(t *testing.T) {
	for _, tc := range []struct {
		name, settings string
		want           macPolicy
	}{
		{"absent", "", macPolicyAbsent},
		{"default without policy list", "<dict/>", macPolicyDefault},
		{"default empty policy list", "<dict><key>trustSettings</key><array/></dict>", macPolicyDefault},
		{"default empty policy", "<dict><key>trustSettings</key><array><dict/></array></dict>", macPolicyDefault},
		{"default result only", "<dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>1</integer></dict></array></dict>", macPolicyDefault},
		{"ssl and basic with default result", "<dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAED</data></dict><dict><key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAEC</data></dict></array></dict>", macPolicyExplicit},
		{"deny", "<dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array></dict>", macPolicyCustom},
		{"ssl constraint", "<dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAED</data><key>kSecTrustSettingsPolicyString</key><string>localhost</string></dict></array></dict>", macPolicyCustom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := adminTrustSettings{}
			if tc.settings != "" {
				xml := "<plist version=\"1.0\"><dict><key>hash</key>" + tc.settings + "</dict></plist>"
				if _, err := plist.Unmarshal([]byte(xml), &fixture.entries); err != nil {
					t.Fatal(err)
				}
			}
			if got := fixture.policy("hash"); got != tc.want {
				t.Fatalf("policy = %v, want %v", got, tc.want)
			}
		})
	}
}
