package app

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"filippo.io/mkcert/internal/certificate"
)

const maxCSRPEMBytes = 1 << 20

func readCSR(path string) (*x509.Certificate, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read CSR: %w", err)
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxCSRPEMBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read CSR: %w", err)
	}
	if len(content) > maxCSRPEMBytes {
		return nil, nil, fmt.Errorf("read CSR: PEM input exceeds %d bytes", maxCSRPEMBytes)
	}
	block, _ := pem.Decode(content)
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return nil, nil, fmt.Errorf("read CSR: expected a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		// x509 includes the source URI when reporting invalid URI SANs.
		if strings.HasPrefix(err.Error(), "x509: cannot parse URI ") {
			return nil, nil, fmt.Errorf("parse CSR: invalid URI SAN")
		}
		return nil, nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("invalid CSR signature: %w", err)
	}
	tpl := &x509.Certificate{
		Subject: csr.Subject, PublicKey: csr.PublicKey,
		DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
		EmailAddresses: csr.EmailAddresses, URIs: csr.URIs,
	}
	// Preserve the historical TLS-server default for CSRs, including
	// requests with email SANs only. Explicit permitted usages override it.
	certificate.ApplyLeafUsageDefaults(tpl, false, true)
	hasSAN, err := applyCSRExtensions(tpl, csr)
	if err != nil {
		return nil, nil, err
	}
	if !hasSAN && csr.Subject.CommonName != "" {
		name := csr.Subject.CommonName
		if ip := net.ParseIP(name); ip != nil {
			tpl.IPAddresses = []net.IP{ip}
		} else if certificate.ValidHostname(name) {
			tpl.DNSNames = []string{name}
		}
	}
	var hosts []string
	hosts = append(hosts, tpl.DNSNames...)
	hosts = append(hosts, tpl.EmailAddresses...)
	for _, ip := range tpl.IPAddresses {
		hosts = append(hosts, ip.String())
	}
	for _, uri := range tpl.URIs {
		if err := certificate.ValidateURISAN(uri); err != nil {
			return nil, nil, err
		}
		hosts = append(hosts, uri.String())
	}
	if len(hosts) == 0 {
		return nil, nil, fmt.Errorf("CSR must contain a supported subject alternative name or a DNS or IP common name")
	}
	return tpl, hosts, nil
}

func applyCSRExtensions(tpl *x509.Certificate, csr *x509.CertificateRequest) (hasSAN bool, err error) {
	for _, ext := range csr.Extensions {
		switch ext.Id.String() {
		case "2.5.29.17": // Subject Alternative Name, populated from the parsed request.
			hasSAN = true
		case "2.5.29.15": // Key Usage.
			var bits asn1.BitString
			rest, err := asn1.Unmarshal(ext.Value, &bits)
			if err != nil || len(rest) != 0 || bits.BitLength > 9 || bits.BitLength == 0 {
				return false, fmt.Errorf("invalid CSR key usage")
			}
			var usage x509.KeyUsage
			for i := 0; i < bits.BitLength; i++ {
				usage |= x509.KeyUsage(bits.At(i)) << i
			}
			if usage == 0 || usage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
				return false, fmt.Errorf("CSR must request a non-CA key usage")
			}
			tpl.KeyUsage = usage
		case "2.5.29.37": // Extended Key Usage.
			usages, err := parseCSRExtendedKeyUsage(ext.Value)
			if err != nil {
				return false, err
			}
			tpl.ExtKeyUsage = usages
		case "2.5.29.19": // Basic Constraints.
			var constraints struct {
				CA      bool `asn1:"optional"`
				PathLen int  `asn1:"optional,default:-1"`
			}
			rest, err := asn1.Unmarshal(ext.Value, &constraints)
			if err != nil || len(rest) != 0 || constraints.CA || constraints.PathLen != -1 {
				return false, fmt.Errorf("CSR must describe an end-entity certificate")
			}
		default:
			if ext.Critical {
				return false, fmt.Errorf("unsupported critical CSR extension %s", ext.Id)
			}
		}
	}
	return hasSAN, nil
}

func parseCSRExtendedKeyUsage(der []byte) ([]x509.ExtKeyUsage, error) {
	var oids []asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(der, &oids)
	if err != nil || len(rest) != 0 || len(oids) == 0 {
		return nil, fmt.Errorf("invalid CSR extended key usage")
	}
	usages := make([]x509.ExtKeyUsage, 0, len(oids))
	for _, oid := range oids {
		switch oid.String() {
		case "1.3.6.1.5.5.7.3.1":
			usages = append(usages, x509.ExtKeyUsageServerAuth)
		case "1.3.6.1.5.5.7.3.2":
			usages = append(usages, x509.ExtKeyUsageClientAuth)
		case "1.3.6.1.5.5.7.3.4":
			usages = append(usages, x509.ExtKeyUsageEmailProtection)
		default:
			return nil, fmt.Errorf("unsupported CSR extended key usage %s", oid)
		}
	}
	return usages, nil
}
