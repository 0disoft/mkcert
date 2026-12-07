package main

import (
	"testing"

	"howett.net/plist"
)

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
