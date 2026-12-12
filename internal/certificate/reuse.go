package certificate

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"strings"
	"time"
)

func ReuseReason(leaf, wanted, ca *x509.Certificate, roots *x509.CertPool, days int, ecdsaKey bool) string {
	if leaf == nil || leaf.IsCA {
		return "pair_invalid"
	}
	if !MatchingSANs(leaf, wanted) {
		return "san_changed"
	}
	if leaf.KeyUsage != wanted.KeyUsage || len(leaf.UnknownExtKeyUsage) > 0 || !EqualSet(leaf.ExtKeyUsage, wanted.ExtKeyUsage) {
		return "usage_changed"
	}
	switch key := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsaKey || key.Params().BitSize != 256 {
			return "key_type_changed"
		}
	case *rsa.PublicKey:
		if ecdsaKey || key.N.BitLen() < 2048 {
			return "key_type_changed"
		}
	default:
		return "key_type_changed"
	}
	now := wanted.NotBefore
	if now.Before(leaf.NotBefore) {
		return "not_yet_valid"
	}
	if !now.Before(leaf.NotAfter) {
		return "expired"
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		if !bytes.Equal(leaf.RawIssuer, ca.RawSubject) || leaf.CheckSignatureFrom(ca) != nil {
			return "signer_changed"
		}
		return "pair_invalid"
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if leaf.NotAfter.After(ca.NotAfter) || (days > 0 && lifetime > time.Duration(days)*Day) {
		return "lifetime_changed"
	}
	if !now.Before(RenewalWindowStart(leaf)) && wanted.NotAfter.After(leaf.NotAfter) {
		return "renewal_due"
	}
	return "valid_pair"
}

func RenewalWindowStart(leaf *x509.Certificate) time.Time {
	// Short certificates get a proportionally shorter renewal window.
	window := min(30*Day, leaf.NotAfter.Sub(leaf.NotBefore)/10)
	return leaf.NotAfter.Add(-window)
}

func EqualSet[T cmp.Ordered](a, b []T) bool {
	sortedSet := func(values []T) []T {
		sorted := slices.Clone(values)
		slices.Sort(sorted)
		return slices.Compact(sorted)
	}
	return slices.Equal(sortedSet(a), sortedSet(b))
}

func MatchingSANs(leaf, wanted *x509.Certificate) bool {
	names := func(c *x509.Certificate) []string {
		var result []string
		for _, dns := range c.DNSNames {
			result = append(result, "dns:"+strings.ToLower(dns))
		}
		for _, ip := range c.IPAddresses {
			result = append(result, "ip:"+ip.String())
		}
		for _, email := range c.EmailAddresses {
			result = append(result, "email:"+email)
		}
		for _, uri := range c.URIs {
			result = append(result, "uri:"+uri.String())
		}
		return result
	}
	actual := names(leaf)
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		// x509.Certificate omits unrecognized SAN types, so compare the encoded
		// count too. An unrelated name type should not silently survive reuse.
		var entries []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &entries)
		if err != nil || len(rest) != 0 || len(entries) != len(actual) {
			return false
		}
	}
	return EqualSet(actual, names(wanted))
}
