// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package app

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
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gofrs/flock"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/fileio"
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

func (m *mkcert) issueCert(tpl *x509.Certificate, hosts []string, out certificateOutput, signer crypto.Signer) error {
	files, err := signedCertificateFiles(out, tpl, m.caCert, signer, m.ecdsa)
	if err != nil {
		return err
	}
	if out.format == formatPEMPair {
		paths, pathErr := m.validateOutputPaths(out.paths())
		if pathErr != nil {
			return pathErr
		}
		for i := range files {
			files[i].Path = paths[i]
		}
		err = fileio.WritePEMPair(files, true)
	} else {
		err = fileio.WriteFiles(files)
	}
	if err != nil {
		return err
	}
	m.printHosts(hosts)
	switch out.format {
	case formatPKCS12:
		log.Printf("\nThe PKCS#12 bundle is at %q ✅\n", out.file)
		log.Print("The legacy PKCS#12 encryption password is the often hardcoded default \"changeit\" ℹ️\n")
	case formatCertificatePEM:
		log.Printf("\nThe certificate is at %q ✅\n\n", out.file)
	case formatCombinedPEM:
		log.Printf("\nThe certificate and key are at %q ✅\n\n", out.file)
	case formatPEMPair:
		log.Printf("\nThe certificate is at %q and the key at %q ✅\n\n", out.file, out.keyFile)
	}
	log.Printf("It will expire on %s 🗓\n\n", tpl.NotAfter.Format("2 January 2006"))
	return nil
}

func signedCertificateFiles(out certificateOutput, tpl, ca *x509.Certificate, signer crypto.Signer, ecdsaKey bool) ([]fileio.Output, error) {
	var privateKey crypto.Signer
	if tpl.PublicKey == nil {
		key, err := generateKey(ecdsaKey, false)
		if err != nil {
			return nil, fmt.Errorf("generate certificate key: %w", err)
		}
		privateKey = key
		tpl.PublicKey = key.Public()
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	tpl.SerialNumber = serial
	cert, err := x509.CreateCertificate(rand.Reader, tpl, ca, tpl.PublicKey, signer)
	if err != nil {
		return nil, fmt.Errorf("generate certificate: %w", err)
	}
	return certificateFiles(out, cert, ca, privateKey)
}

func certificateFiles(out certificateOutput, cert []byte, ca *x509.Certificate, key crypto.Signer) ([]fileio.Output, error) {
	if out.format == formatPKCS12 {
		leaf, err := x509.ParseCertificate(cert)
		if err != nil {
			return nil, fmt.Errorf("parse generated certificate: %w", err)
		}
		bundle, err := pkcs12.LegacyRC2.Encode(key, leaf, []*x509.Certificate{ca}, "changeit")
		if err != nil {
			return nil, fmt.Errorf("generate PKCS#12: %w", err)
		}
		return []fileio.Output{{Path: out.file, Data: bundle, Mode: 0600}}, nil
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	if out.format == formatCertificatePEM {
		return []fileio.Output{{Path: out.file, Data: certPEM, Mode: 0644}}, nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode certificate key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if out.format == formatCombinedPEM {
		return []fileio.Output{{Path: out.file, Data: append(certPEM, keyPEM...), Mode: 0600}}, nil
	}
	return []fileio.Output{{Path: out.file, Data: certPEM, Mode: 0644}, {Path: out.keyFile, Data: keyPEM, Mode: 0600}}, nil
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

func generateKey(ecdsaKey, rootCA bool) (crypto.Signer, error) {
	if ecdsaKey {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if rootCA {
		return rsa.GenerateKey(rand.Reader, 3072)
	}
	return rsa.GenerateKey(rand.Reader, 2048)
}

func randomSerialNumber() (*big.Int, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, serialNumberLimit)
}

const maxPEMInputSize = 1 << 20

func readCAInput(path string) ([]byte, error) {
	// CAROOT may refer to an existing CA through symbolic links.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	return readBoundedRegularFile(resolved, maxPEMInputSize)
}

func (m *mkcert) loadPublicCA(create bool) (bool, error) {
	certPath := filepath.Join(m.CAROOT, rootName)
	certPEM, err := readCAInput(certPath)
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
	return true, nil
}

func (m *mkcert) loadSigningCA(create bool) (crypto.Signer, error) {
	found, err := m.loadCommandCA(create)
	if err != nil || !found {
		return nil, err
	}
	return m.loadCAKey()
}

func (m *mkcert) loadCAKey() (crypto.Signer, error) {
	if m.caCert.KeyUsage != 0 && m.caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("%s key usage does not allow certificate signing", rootName)
	}
	key, err := readCAKey(filepath.Join(m.CAROOT, rootKeyName))
	if err != nil {
		return nil, err
	}
	certPublicKey, err := x509.MarshalPKIXPublicKey(m.caCert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encode the CA certificate's public key: %w", err)
	}
	keyPublicKey, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, fmt.Errorf("encode the CA key's public key: %w", err)
	}
	if !bytes.Equal(certPublicKey, keyPublicKey) {
		return nil, fmt.Errorf("%s and %s do not match; restore the original pair or use a different CAROOT", rootName, rootKeyName)
	}
	return key, nil
}

func readCAKey(path string) (crypto.Signer, error) {
	keyPEM, err := readCAInput(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("cannot issue a certificate without %s in CAROOT", rootKeyName)
	}
	if err != nil {
		return nil, fmt.Errorf("read the CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("read the CA key: unexpected content")
	}
	privateKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the CA key: %w", err)
	}
	key, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("the CA private key cannot sign certificates")
	}
	return key, nil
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
	existing, err := readCAInput(certPath)
	if !errors.Is(err, os.ErrNotExist) {
		return existing, err
	}
	for _, name := range []string{rootName, rootKeyName} {
		info, err := os.Lstat(filepath.Join(m.CAROOT, name))
		switch {
		case err == nil && name == rootKeyName && m.recoverRotationCA && info.Mode().IsRegular():
			return m.completeRotationCA(certPath)
		case err == nil:
			return nil, fmt.Errorf("incomplete CA in CAROOT: %s already exists; restore the original pair or use a different CAROOT", name)
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	return m.newCA()
}

func (m *mkcert) completeRotationCA(certPath string) ([]byte, error) {
	key, err := readCAKey(filepath.Join(m.CAROOT, rootKeyName))
	if err != nil {
		return nil, err
	}
	_, ecKey := key.(*ecdsa.PrivateKey)
	_, rsaKey := key.(*rsa.PrivateKey)
	if ecKey != m.ecdsa || (!ecKey && !rsaKey) {
		return nil, fmt.Errorf("the incomplete rotation CA key does not match the selected algorithm")
	}
	data, err := makeRootCertificate(key)
	if err != nil {
		return nil, err
	}
	if err := fileio.WriteFiles([]fileio.Output{{Path: certPath, Data: data, Mode: 0644}}); err != nil {
		return nil, err
	}
	log.Print("Completed the reserved rotation CA using its existing key.")
	return data, nil
}

func makeRootCertificate(priv crypto.Signer) ([]byte, error) {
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
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), nil
}

func (m *mkcert) newCA() ([]byte, error) {
	priv, err := generateKey(m.ecdsa, true)
	if err != nil {
		return nil, fmt.Errorf("generate the CA key: %w", err)
	}
	certPEM, err := makeRootCertificate(priv)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("encode CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	keyPath := filepath.Join(m.CAROOT, rootKeyName)
	// Publish the key first so a published certificate always has its key.
	if err := fileio.WriteFilesWithRollback([]fileio.Output{
		{Path: keyPath, Data: keyPEM, Mode: 0600, Private: true},
		{Path: filepath.Join(m.CAROOT, rootName), Data: certPEM, Mode: 0644},
	}, func() error {
		// This runs only if our key was published and publishing the
		// certificate failed. Leave any independently replaced key alone.
		current, err := os.ReadFile(keyPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read new CA key for rollback: %w", err)
		}
		if !bytes.Equal(current, keyPEM) {
			return fmt.Errorf("new CA key changed before rollback: %q", keyPath)
		}
		if err := os.Remove(keyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("roll back new CA key: %w", err)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("save CA: %w", err)
	}
	log.Printf("Created a new local CA 💥\n")
	return certPEM, nil
}

func (m *mkcert) leafTemplate(args []string) (*x509.Certificate, []string, error) {
	tpl, hosts, err := leafTemplate(args, m.client)
	if err == nil && m.pkcs12 {
		// IIS shows the deprecated Common Name for PKCS #12 certificates.
		tpl.Subject.CommonName = hosts[0]
	}
	return tpl, hosts, err
}

func leafTemplate(args []string, client bool) (*x509.Certificate, []string, error) {
	return certificate.LeafTemplate(args, client, userAndHostname)
}
