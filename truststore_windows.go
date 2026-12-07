// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	FirefoxProfiles     = []string{os.Getenv("USERPROFILE") + "\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles"}
	CertutilInstallHelp = "" // certutil unsupported on Windows
	NSSBrowsers         = "Firefox"
)

func (m *mkcert) installPlatform() bool {
	store, err := openWindowsRootStore()
	fatalIfErr(err, "open root store")
	defer store.close()
	fatalIfErr(store.addCert(m.caCert.Raw), "add cert")
	return true
}

func (m *mkcert) uninstallPlatform() bool {
	// We'll just remove all certs with the same serial number
	// Open root store
	store, err := openWindowsRootStore()
	fatalIfErr(err, "open root store")
	defer store.close()
	// Do the deletion
	deletedAny, err := store.deleteCertsWithSerial(m.caCert.SerialNumber)
	if err == nil && !deletedAny {
		err = fmt.Errorf("no certs found")
	}
	fatalIfErr(err, "delete cert")
	return true
}

type windowsRootStore windows.Handle

func openWindowsRootStore() (windowsRootStore, error) {
	root, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0, err
	}
	store, err := windows.CertOpenSystemStore(0, root)
	return windowsRootStore(store), err
}

func (w windowsRootStore) close() error {
	return windows.CertCloseStore(windows.Handle(w), 0)
}

func (w windowsRootStore) addCert(cert []byte) error {
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &cert[0], uint32(len(cert)))
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(ctx)
	return windows.CertAddCertificateContextToStore(windows.Handle(w), ctx, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil)
}

func (w windowsRootStore) deleteCertsWithSerial(serial *big.Int) (bool, error) {
	var cert *windows.CertContext
	defer func() {
		if cert != nil {
			_ = windows.CertFreeCertificateContext(cert)
		}
	}()
	deletedAny := false
	for {
		var err error
		cert, err = windows.CertEnumCertificatesInStore(windows.Handle(w), cert)
		if cert == nil {
			if errors.Is(err, windows.Errno(windows.CRYPT_E_NOT_FOUND)) {
				return deletedAny, nil
			}
			return deletedAny, fmt.Errorf("enumerate certificates: %w", err)
		}
		parsed, err := x509.ParseCertificate(unsafe.Slice(cert.EncodedCert, cert.Length))
		if err != nil || parsed.SerialNumber == nil || parsed.SerialNumber.Cmp(serial) != 0 {
			continue
		}
		// Deletion frees its context; keep the enumeration's context live.
		duplicate := windows.CertDuplicateCertificateContext(cert)
		if duplicate == nil {
			return deletedAny, fmt.Errorf("duplicate certificate context")
		}
		if err := windows.CertDeleteCertificateFromStore(duplicate); err != nil {
			return deletedAny, fmt.Errorf("delete certificate: %w", err)
		}
		deletedAny = true
	}
}
