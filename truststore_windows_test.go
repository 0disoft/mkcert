package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsStoreAddAndDelete(t *testing.T) {
	handle, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, windows.CERT_STORE_CREATE_NEW_FLAG, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := windowsRootStore(handle)
	defer store.close()

	for i := 0; i < 2; i++ {
		m := &mkcert{CAROOT: t.TempDir(), ecdsa: true}
		if _, err := m.loadCA(true, true); err != nil {
			t.Fatal(err)
		}
		if err := store.addCert(m.caCert.Raw); err != nil {
			t.Fatal(err)
		}
		if removed, err := store.deleteCertsWithSerial(m.caCert.SerialNumber); !removed || err != nil {
			t.Fatalf("delete existing CA: removed %v, error %v", removed, err)
		}
		if removed, err := store.deleteCertsWithSerial(m.caCert.SerialNumber); removed || err != nil {
			t.Fatalf("delete absent CA: removed %v, error %v", removed, err)
		}
	}
}
