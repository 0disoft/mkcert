// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package truststore

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func (m *Authority) platformTarget() Target {
	target := Target{Store: "system", Path: `CurrentUser\Root`, Verification: "system_x509"}
	if m.Certificate == nil {
		return target
	}
	target.Inspect = func() (State, error) {
		store, err := openCurrentUserWindowsRoot(true)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return m.systemTrust(false)
		}
		if err != nil {
			return State{}, err
		}
		defer store.close()
		registered, err := store.findCert(m.Certificate.Raw, false)
		if err != nil {
			return State{}, err
		}
		return m.systemTrust(registered)
	}
	target.InstallNew = func() (bool, error) {
		root, err := windows.UTF16PtrFromString("ROOT")
		if err != nil {
			return false, err
		}
		handle, err := windows.CertOpenSystemStore(0, root)
		if err != nil {
			return false, fmt.Errorf("open Windows root store: %w", err)
		}
		store := windowsRootStore(handle)
		defer store.close()
		return store.addNewCert(m.Certificate.Raw)
	}
	target.Install = func() error {
		_, err := target.InstallNew()
		return err
	}
	target.Remove = func() error {
		store, err := openCurrentUserWindowsRoot(false)
		if err != nil {
			return err
		}
		defer store.close()
		_, err = store.findCert(m.Certificate.Raw, true)
		return err
	}
	return target
}

type windowsRootStore windows.Handle

func openCurrentUserWindowsRoot(readOnly bool) (windowsRootStore, error) {
	root, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0, err
	}
	flags := uint32(windows.CERT_SYSTEM_STORE_CURRENT_USER | windows.CERT_STORE_OPEN_EXISTING_FLAG)
	if readOnly {
		flags |= windows.CERT_STORE_READONLY_FLAG
	}
	// Inspect and delete only the current user's physical store. The logical
	// store also exposes roots inherited from LocalMachine.
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_REGISTRY,
		0, 0, flags, uintptr(unsafe.Pointer(root)))
	runtime.KeepAlive(root)
	if err != nil {
		return 0, fmt.Errorf("open current user's Windows root store: %w", err)
	}
	return windowsRootStore(store), nil
}

func (w windowsRootStore) close() error {
	return windows.CertCloseStore(windows.Handle(w), 0)
}

func (w windowsRootStore) addCert(cert []byte) error {
	_, err := w.addNewCert(cert)
	return err
}

func (w windowsRootStore) addNewCert(cert []byte) (bool, error) {
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &cert[0], uint32(len(cert)))
	if err != nil {
		return false, err
	}
	defer windows.CertFreeCertificateContext(ctx)
	err = windows.CertAddCertificateContextToStore(windows.Handle(w), ctx, windows.CERT_STORE_ADD_NEW, nil)
	if errors.Is(err, windows.Errno(windows.CRYPT_E_EXISTS)) {
		if matches, findErr := w.findCert(cert, false); findErr == nil && matches {
			return false, nil
		}
	}
	return err == nil, err
}

func (w windowsRootStore) findCert(der []byte, remove bool) (bool, error) {
	var cert *windows.CertContext
	for {
		var err error
		cert, err = windows.CertEnumCertificatesInStore(windows.Handle(w), cert)
		if cert == nil {
			if errors.Is(err, windows.Errno(windows.CRYPT_E_NOT_FOUND)) {
				return false, nil
			}
			return false, fmt.Errorf("enumerate Windows root certificates: %w", err)
		}
		if !bytes.Equal(unsafe.Slice(cert.EncodedCert, cert.Length), der) {
			continue
		}
		if remove {
			// The deletion API takes ownership of the matching context.
			err = windows.CertDeleteCertificateFromStore(cert)
		} else {
			err = windows.CertFreeCertificateContext(cert)
		}
		return true, err
	}
}
