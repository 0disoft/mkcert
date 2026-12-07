package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsPrivateOutputDoesNotInheritDirectoryReadAccess(t *testing.T) {
	dir, _ := setupIssuance(t)
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + owner.User.Sid.String() + ")(A;OICI;GR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := parent.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	public, private := filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "leaf-key.pem")
	m := &mkcert{ecdsa: true, certFile: public, keyFile: private}
	if err := m.run([]string{"localhost"}); err != nil {
		t.Fatal(err)
	}

	assertPrivate := func(path string) {
		t.Helper()
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		handle := windows.Handle(file.Fd())
		if err := checkPrivateDACL(handle); err != nil {
			t.Fatal(err)
		}
		actual, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(actual.String(), ";;;BU)") {
			t.Fatal("private output retained the parent directory's Users permission")
		}
		if info, err := file.Stat(); err != nil || info.Size() == 0 {
			t.Fatalf("expected a written private file, got %v, %v", info, err)
		}
	}
	assertPrivate(private)
	assertPrivate(filepath.Join(m.CAROOT, rootKeyName))
	actual, err := windows.GetNamedSecurityInfo(public, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(actual.String(), ";;;BU)") {
		t.Fatal("public certificate did not retain directory permissions")
	}
}
