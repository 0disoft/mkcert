//go:build linux || darwin

package main

import (
	"os"
	"syscall"
)

func identifyProjectFile(info os.FileInfo) (projectFileID, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		return projectFileID{}, false
	}
	// Match os.SameFile on Linux and macOS, including files on different devices.
	return projectFileID{device: uint64(stat.Dev), inode: uint64(stat.Ino)}, true
}
