//go:build !windows

package main

import "os"

func createStagedFile(dir string, mode os.FileMode) (*os.File, error) {
	return os.CreateTemp(dir, ".mkcert-*")
}

func captureOutputPermissions(path string, mode os.FileMode) (func() error, error) {
	return func() error { return os.Chmod(path, mode) }, nil
}
