package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
)

// Two years and three calendar months span at most 823 days.
const maxLeafDays = 823
const certificateDay = 24 * time.Hour

var hostnameRegexp = regexp.MustCompile(`(?i)^(\*\.)?[0-9a-z_-]([0-9a-z._-]*[0-9a-z_-])?$`)

func (m *mkcert) leafTemplate(args []string) (*x509.Certificate, []string, error) {
	tpl, hosts, err := leafTemplate(args, m.client)
	if err == nil && m.pkcs12 {
		// IIS shows the deprecated Common Name for PKCS #12 certificates.
		tpl.Subject.CommonName = hosts[0]
	}
	return tpl, hosts, err
}

func leafTemplate(args []string, client bool) (*x509.Certificate, []string, error) {
	tpl := &x509.Certificate{
		Subject: pkix.Name{
			Organization:       []string{"mkcert development certificate"},
			OrganizationalUnit: []string{userAndHostname},
		},
	}
	hosts := make([]string, 0, len(args))
	for _, name := range args {
		if ip := net.ParseIP(name); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if email, err := mail.ParseAddress(name); err == nil && email.Address == name {
			for _, r := range name {
				if r > unicode.MaxASCII {
					return nil, nil, fmt.Errorf("email address %q must be ASCII for an X.509 email SAN", name)
				}
			}
			tpl.EmailAddresses = append(tpl.EmailAddresses, name)
		} else if uri, err := url.Parse(name); err == nil && uri.Scheme != "" && uri.Host != "" {
			if err := validateURISAN(uri); err != nil {
				return nil, nil, err
			}
			tpl.URIs = append(tpl.URIs, uri)
		} else {
			if strings.Contains(name, "://") {
				return nil, nil, fmt.Errorf("invalid URI SAN")
			}
			dnsName, err := idna.ToASCII(name)
			if err != nil {
				return nil, nil, fmt.Errorf("%q is not a valid hostname, IP, URL or email: %w", name, err)
			}
			if !hostnameRegexp.MatchString(dnsName) {
				return nil, nil, fmt.Errorf("%q is not a valid hostname, IP, URL or email", name)
			}
			tpl.DNSNames = append(tpl.DNSNames, dnsName)
			name = dnsName
		}
		hosts = append(hosts, name)
	}
	applyLeafUsageDefaults(tpl, client, false)
	return tpl, hosts, nil
}

func validateURISAN(uri *url.URL) error {
	if password, ok := uri.User.Password(); ok && password != "" {
		return fmt.Errorf("URI SAN must not contain a password")
	}
	return nil
}

func applyLeafUsageDefaults(tpl *x509.Certificate, client, defaultServer bool) {
	tpl.KeyUsage = x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
	if client {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if defaultServer || len(tpl.IPAddresses)+len(tpl.DNSNames)+len(tpl.URIs) > 0 {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	if len(tpl.EmailAddresses) > 0 {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageEmailProtection)
	}
}

func leafExpiry(start, caExpiry time.Time, days int) time.Time {
	expiry := start.AddDate(2, 3, 0)
	if days > 0 {
		if requested := start.Add(time.Duration(days) * certificateDay); requested.Before(expiry) {
			expiry = requested
		}
	}
	if caExpiry.Before(expiry) {
		expiry = caExpiry
	}
	return expiry
}

func setLeafValidity(tpl, ca *x509.Certificate, now time.Time, days int) error {
	now = now.Truncate(time.Second)
	if now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return fmt.Errorf("the local CA is not valid at %s (valid from %s to %s)", now.Format(time.RFC3339),
			ca.NotBefore.Format(time.RFC3339), ca.NotAfter.Format(time.RFC3339))
	}
	tpl.NotBefore, tpl.NotAfter = now.UTC(), leafExpiry(now, ca.NotAfter, days).UTC()
	return nil
}
