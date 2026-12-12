package fileio

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gofrs/flock"
)

const EnsureLockName = ".mkcert-ensure.lock"

func LockPEMPair(paths []string) (func(), error) {
	return LockPEMOutputs(paths)
}

func LockPEMOutputs(paths []string) (func(), error) {
	return LockPEMOutputsContext(context.Background(), paths)
}

func LockPEMOutputsContext(ctx context.Context, paths []string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Acquire output directories in a stable order, including two directories
	// on different filesystems. Retain the lock files so every process opens
	// the same file even when another process is waiting.
	var dirs []string
	var infos []os.FileInfo
	for _, path := range paths {
		dir := filepath.Dir(path)
		if slices.ContainsFunc(dirs, func(other string) bool { return SamePath(other, dir) }) {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("inspect certificate output directory %q: %w", dir, err)
		}
		// A mount can expose the same directory under a different spelling.
		if slices.ContainsFunc(infos, func(other os.FileInfo) bool { return os.SameFile(other, info) }) {
			continue
		}
		dirs, infos = append(dirs, dir), append(infos, info)
	}
	slices.SortFunc(dirs, func(a, b string) int {
		if order := cmp.Compare(strings.ToLower(a), strings.ToLower(b)); order != 0 {
			return order
		}
		return cmp.Compare(a, b)
	})
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var locks []*flock.Flock
	unlock := func() {
		for _, lock := range locks {
			_ = lock.Unlock()
		}
	}
	for _, dir := range dirs {
		name := filepath.Join(dir, EnsureLockName)
		if err := ValidateOutput(name); err != nil {
			unlock()
			return nil, err
		}
		lock := flock.New(name, flock.SetPermissions(0600))
		locked, err := lock.TryLockContext(wait, 50*time.Millisecond)
		if !locked {
			unlock()
			if err != nil {
				return nil, fmt.Errorf("lock certificate outputs in %q: %w", dir, err)
			}
			return nil, fmt.Errorf("lock certificate outputs in %q: another process is updating them", dir)
		}
		locks = append(locks, lock)
	}
	if err := ctx.Err(); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}
