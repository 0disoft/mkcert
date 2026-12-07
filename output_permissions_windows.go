package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func createStagedFile(dir string, mode os.FileMode) (*os.File, error) {
	if mode.Perm()&0077 != 0 {
		return os.CreateTemp(dir, ".mkcert-*")
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("identify the private file owner: %w", err)
	}
	// Protect the DACL against parent inheritance. Only the generating
	// account and Local System receive an access entry.
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FA;;;SY)")
	if err != nil {
		return nil, err
	}
	attrs := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	for i := 0; i < 10; i++ {
		name, err := nativeOutputPath(filepath.Join(dir, ".mkcert-"+rand.Text()))
		if err != nil {
			return nil, err
		}
		path, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ,
			&attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := checkPrivateDACL(handle); err != nil {
			_ = windows.CloseHandle(handle)
			_ = os.Remove(name)
			return nil, err
		}
		return os.NewFile(uintptr(handle), name), nil
	}
	return nil, fmt.Errorf("could not allocate a private staging file")
}

func checkPrivateDACL(handle windows.Handle) error {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect private staging file ACL: %w", err)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 || acl == nil {
		return fmt.Errorf("the output filesystem did not apply a protected DACL")
	}
	return nil
}

func captureOutputPermissions(path string, mode os.FileMode) (func() error, error) {
	name, err := nativeOutputPath(path)
	if err != nil {
		return nil, err
	}
	descriptor, err := windows.GetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return nil, err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return nil, err
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		flags = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return func() error {
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
		return windows.SetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, flags, nil, nil, acl, nil)
	}, nil
}

func nativeOutputPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil || len(path) < 248 || strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return path, err
	}
	if strings.HasPrefix(path, `\\`) {
		return `\\?\UNC\` + path[2:], nil
	}
	return `\\?\` + path, nil
}
