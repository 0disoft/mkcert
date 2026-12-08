//go:build !linux && !darwin

package main

import "os"

func identifyProjectFile(os.FileInfo) (projectFileID, bool) {
	return projectFileID{}, false
}
