//go:build !linux && !darwin

package app

import (
	"os"
)

func identifyProjectFile(os.FileInfo) (projectFileID, bool) {
	return projectFileID{}, false
}
