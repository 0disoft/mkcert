package truststore

import (
	"testing"

	"golang.org/x/sys/windows"

	"filippo.io/mkcert/internal/testutil"
)

func TestWindowsStoreDeletesExactCertificate(t *testing.T) {
	handle, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, windows.CERT_STORE_CREATE_NEW_FLAG, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := windowsRootStore(handle)
	defer store.close()

	ca := testutil.TrustCA(t, "first CA")
	other := testutil.TrustCA(t, "second CA")
	for _, der := range [][]byte{ca, other, ca} {
		if err := store.addCert(der); err != nil {
			t.Fatal(err)
		}
	}
	if removed, err := store.findCert(ca, true); !removed || err != nil {
		t.Fatalf("delete existing CA: removed %v, error %v", removed, err)
	}
	if removed, err := store.findCert(ca, true); removed || err != nil {
		t.Fatalf("delete absent CA: removed %v, error %v", removed, err)
	}
	if found, err := store.findCert(other, false); !found || err != nil {
		t.Fatalf("unrelated CA with the same serial: found %v, error %v", found, err)
	}
}
