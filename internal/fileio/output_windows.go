package fileio

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func restrictPrivateOutput(file *os.File) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	// os.CreateTemp provides a handle without WRITE_DAC. The temporary file
	// is empty until the DACL is installed and checked on the open handle.
	if err := windows.SetNamedSecurityInfo(file.Name(), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	actual, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	flags, _, err := actual.Control()
	if err != nil {
		return err
	}
	if flags&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("the output file still inherits its access control list")
	}
	return nil
}
