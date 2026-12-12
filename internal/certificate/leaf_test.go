package certificate

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestLeafValidityPolicy(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		days int
		ca   *x509.Certificate
		want time.Time
	}{
		{"default", 0, &x509.Certificate{NotAfter: now.AddDate(3, 0, 0)}, time.Date(2029, 3, 7, 10, 0, 0, 0, time.UTC)},
		{"short requested lifetime", 7, &x509.Certificate{NotAfter: now.AddDate(3, 0, 0)}, now.AddDate(0, 0, 7)},
		{"CA caps requested lifetime", 7, &x509.Certificate{NotAfter: now.Add(2 * time.Hour)}, now.Add(2 * time.Hour)},
		{"CA caps default lifetime", 0, &x509.Certificate{NotAfter: now.Add(2 * time.Hour)}, now.Add(2 * time.Hour)},
		{"expired CA", 0, &x509.Certificate{NotAfter: now}, time.Time{}},
		{"future CA", 1, &x509.Certificate{NotBefore: now.Add(time.Hour), NotAfter: now.AddDate(3, 0, 0)}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tpl := &x509.Certificate{}
			err := SetLeafValidity(tpl, tc.ca, now, tc.days)
			if tc.want.IsZero() {
				if err == nil {
					t.Fatal("accepted unusable CA")
				}
				return
			}
			if err != nil || !tpl.NotBefore.Equal(now) || !tpl.NotAfter.Equal(tc.want) {
				t.Fatalf("validity = %v through %v, want %v through %v: %v", tpl.NotBefore, tpl.NotAfter, now, tc.want, err)
			}
		})
	}
}
