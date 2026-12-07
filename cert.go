// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/mail"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gofrs/flock"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

var userAndHostname string

func init() {
	u, err := user.Current()
	if err == nil {
		userAndHostname = u.Username + "@"
	}
	if h, err := os.Hostname(); err == nil {
		userAndHostname += h
	}
	if err == nil && u.Name != "" && u.Name != u.Username {
		userAndHostname += " (" + u.Name + ")"
	}
}

func (m *mkcert) makeCert(hosts, outputs []string) error {
	tpl := &x509.Certificate{
		Subject: pkix.Name{
			Organization:       []string{"mkcert development certificate"},
			OrganizationalUnit: []string{userAndHostname},
		},
		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}

	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if email, err := mail.ParseAddress(h); err == nil && email.Address == h {
			tpl.EmailAddresses = append(tpl.EmailAddresses, h)
		} else if uriName, err := url.Parse(h); err == nil && uriName.Scheme != "" && uriName.Host != "" {
			tpl.URIs = append(tpl.URIs, uriName)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}

	if m.client {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if len(tpl.IPAddresses) > 0 || len(tpl.DNSNames) > 0 || len(tpl.URIs) > 0 {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	if len(tpl.EmailAddresses) > 0 {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageEmailProtection)
	}

	// IIS (the main target of PKCS #12 files), only shows the deprecated
	// Common Name in the UI. See issue #115.
	if m.pkcs12 {
		tpl.Subject.CommonName = hosts[0]
	}

	return m.issueCert(tpl, hosts, outputs)
}

func (m *mkcert) issueCert(tpl *x509.Certificate, hosts, outputs []string) error {
	var privateKey crypto.Signer
	if tpl.PublicKey == nil {
		key, err := m.generateKey(false)
		if err != nil {
			return fmt.Errorf("generate certificate key: %w", err)
		}
		privateKey = key
		tpl.PublicKey = key.Public()
	}
	now := time.Now()
	serial, err := randomSerialNumber()
	if err != nil {
		return fmt.Errorf("generate serial number: %w", err)
	}
	tpl.SerialNumber = serial
	// Preserve mkcert's existing validity period for locally issued leaf certificates.
	tpl.NotBefore, tpl.NotAfter = now, now.AddDate(2, 3, 0)
	cert, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, tpl.PublicKey, m.caKey)
	if err != nil {
		return fmt.Errorf("generate certificate: %w", err)
	}

	files, err := certificateFiles(outputs, cert, m.caCert, privateKey, m.pkcs12)
	if err != nil {
		return err
	}
	if err := writeFiles(files); err != nil {
		return err
	}
	m.printHosts(hosts)
	switch {
	case m.pkcs12:
		log.Printf("\nThe PKCS#12 bundle is at %q ✅\n", outputs[0])
		log.Print("The legacy PKCS#12 encryption password is the often hardcoded default \"changeit\" ℹ️\n")
	case privateKey == nil:
		log.Printf("\nThe certificate is at %q ✅\n\n", outputs[0])
	case len(outputs) == 1:
		log.Printf("\nThe certificate and key are at %q ✅\n\n", outputs[0])
	default:
		log.Printf("\nThe certificate is at %q and the key at %q ✅\n\n", outputs[0], outputs[1])
	}
	log.Printf("It will expire on %s 🗓\n\n", tpl.NotAfter.Format("2 January 2006"))
	return nil
}

func certificateFiles(paths []string, cert []byte, ca *x509.Certificate, key crypto.Signer, p12 bool) ([]outputFile, error) {
	if p12 {
		leaf, err := x509.ParseCertificate(cert)
		if err != nil {
			return nil, fmt.Errorf("parse generated certificate: %w", err)
		}
		bundle, err := pkcs12.LegacyRC2.Encode(key, leaf, []*x509.Certificate{ca}, "changeit")
		if err != nil {
			return nil, fmt.Errorf("generate PKCS#12: %w", err)
		}
		return []outputFile{{paths[0], bundle, 0600}}, nil
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	if key == nil {
		return []outputFile{{paths[0], certPEM, 0644}}, nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode certificate key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if len(paths) == 1 {
		return []outputFile{{paths[0], append(certPEM, keyPEM...), 0600}}, nil
	}
	return []outputFile{{paths[0], certPEM, 0644}, {paths[1], keyPEM, 0600}}, nil
}

func (m *mkcert) printHosts(hosts []string) {
	secondLvlWildcardRegexp := regexp.MustCompile(`(?i)^\*\.[0-9a-z_-]+$`)
	log.Printf("\nCreated a new certificate valid for the following names 📜")
	for _, h := range hosts {
		log.Printf(" - %q", h)
		if secondLvlWildcardRegexp.MatchString(h) {
			log.Printf("   Warning: many browsers don't support second-level wildcards like %q ⚠️", h)
		}
	}

	for _, h := range hosts {
		if strings.HasPrefix(h, "*.") {
			log.Printf("\nReminder: X.509 wildcards only go one level deep, so this won't match a.b.%s ℹ️", h[2:])
			break
		}
	}
}

func (m *mkcert) generateKey(rootCA bool) (crypto.Signer, error) {
	if m.ecdsa {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if rootCA {
		return rsa.GenerateKey(rand.Reader, 3072)
	}
	return rsa.GenerateKey(rand.Reader, 2048)
}

func (m *mkcert) fileNames(hosts []string) (certFile, keyFile, p12File string) {
	defaultName := safeFileName.Replace(hosts[0])
	if len(hosts) > 1 {
		defaultName += "+" + strconv.Itoa(len(hosts)-1)
	}
	if m.client {
		defaultName += "-client"
	}

	certFile = "./" + defaultName + ".pem"
	if m.certFile != "" {
		certFile = m.certFile
	}
	keyFile = "./" + defaultName + "-key.pem"
	if m.keyFile != "" {
		keyFile = m.keyFile
	}
	p12File = "./" + defaultName + ".p12"
	if m.p12File != "" {
		p12File = m.p12File
	}

	return
}

func randomSerialNumber() (*big.Int, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, serialNumberLimit)
}

// loadCA loads a public CA for trust operations and also loads its matching key for issuance.
func (m *mkcert) loadCA(create, signing bool) (bool, error) {
	certPath := filepath.Join(m.CAROOT, rootName)
	certPEM, err := os.ReadFile(certPath)
	if errors.Is(err, os.ErrNotExist) && create {
		certPEM, err = m.initializeCA()
	}
	if errors.Is(err, os.ErrNotExist) && !create {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the CA certificate: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return false, fmt.Errorf("read the CA certificate: unexpected content")
	}
	m.caCert, err = x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return false, fmt.Errorf("parse the CA certificate: %w", err)
	}
	if !m.caCert.BasicConstraintsValid || !m.caCert.IsCA {
		return false, fmt.Errorf("%s is not a CA certificate", certPath)
	}
	if !signing {
		return true, nil
	}
	keyPEM, err := os.ReadFile(filepath.Join(m.CAROOT, rootKeyName))
	if errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("cannot issue a certificate without %s in CAROOT", rootKeyName)
	}
	if err != nil {
		return false, fmt.Errorf("read the CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return false, fmt.Errorf("read the CA key: unexpected content")
	}
	privateKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return false, fmt.Errorf("parse the CA key: %w", err)
	}
	key, ok := privateKey.(crypto.Signer)
	if !ok {
		return false, fmt.Errorf("the CA private key cannot sign certificates")
	}
	certPublicKey, err := x509.MarshalPKIXPublicKey(m.caCert.PublicKey)
	if err != nil {
		return false, fmt.Errorf("encode the CA certificate's public key: %w", err)
	}
	keyPublicKey, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return false, fmt.Errorf("encode the CA key's public key: %w", err)
	}
	if !bytes.Equal(certPublicKey, keyPublicKey) {
		return false, fmt.Errorf("%s and %s do not match; restore the original pair or use a different CAROOT", rootName, rootKeyName)
	}
	m.caKey = key
	return true, nil
}

func (m *mkcert) initializeCA() ([]byte, error) {
	if err := os.MkdirAll(m.CAROOT, 0700); err != nil {
		return nil, fmt.Errorf("create CAROOT: %w", err)
	}
	// Keep the lock file between runs so all processes lock the same file.
	lock := flock.New(filepath.Join(m.CAROOT, caLockName), flock.SetPermissions(0600))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	locked, err := lock.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("lock CAROOT: %w", err)
	}
	if !locked {
		return nil, fmt.Errorf("lock CAROOT: another process is initializing the CA")
	}
	defer lock.Unlock()

	certPath := filepath.Join(m.CAROOT, rootName)
	existing, err := os.ReadFile(certPath)
	if !errors.Is(err, os.ErrNotExist) {
		return existing, err
	}
	for _, name := range []string{rootName, rootKeyName} {
		_, err := os.Lstat(filepath.Join(m.CAROOT, name))
		switch {
		case err == nil:
			return nil, fmt.Errorf("incomplete CA in CAROOT: %s already exists; restore the original pair or use a different CAROOT", name)
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	return m.newCA()
}

func (m *mkcert) newCA() ([]byte, error) {
	priv, err := m.generateKey(true)
	if err != nil {
		return nil, fmt.Errorf("generate the CA key: %w", err)
	}
	pub := priv.Public()

	spkiASN1, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("encode the CA public key: %w", err)
	}

	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	_, err = asn1.Unmarshal(spkiASN1, &spki)
	if err != nil {
		return nil, fmt.Errorf("decode the CA public key: %w", err)
	}

	skid := sha1.Sum(spki.SubjectPublicKey.Bytes)

	serial, err := randomSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("generate CA serial number: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization:       []string{"mkcert development CA"},
			OrganizationalUnit: []string{userAndHostname},

			// The CommonName is required by iOS to show the certificate in the
			// "Certificate Trust Settings" menu.
			// https://github.com/FiloSottile/mkcert/issues/47
			CommonName: "mkcert " + userAndHostname,
		},
		SubjectKeyId: skid[:],

		NotAfter:  time.Now().AddDate(10, 0, 0),
		NotBefore: time.Now(),

		KeyUsage: x509.KeyUsageCertSign,

		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("generate CA certificate: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("encode CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	// Publish the key first so a published certificate always has its key.
	if err := writeFiles([]outputFile{
		{filepath.Join(m.CAROOT, rootKeyName), keyPEM, 0600},
		{filepath.Join(m.CAROOT, rootName), certPEM, 0644},
	}); err != nil {
		return nil, fmt.Errorf("save CA: %w", err)
	}
	log.Printf("Created a new local CA 💥\n")
	return certPEM, nil
}

func (m *mkcert) caUniqueName() string {
	return "mkcert development CA " + m.caCert.SerialNumber.String()
}
