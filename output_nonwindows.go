//go:build !windows

package main

import "os"

// os.CreateTemp already creates the staging file with mode 0600.
func restrictPrivateOutput(*os.File) error { return nil }
