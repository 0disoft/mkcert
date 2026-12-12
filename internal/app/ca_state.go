package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"

	"filippo.io/mkcert/internal/fileio"
)

const maxCAStateSize = 1 << 20

func openRegular(path string) (*os.File, error) {
	if err := fileio.ValidateOutput(path); err != nil {
		return nil, err
	}
	return os.Open(path)
}

func readCAState(path string, value any) error {
	return readStrictJSONFile(path, maxCAStateSize, value)
}

func readBoundedRegularFile(path string, maxBytes int) ([]byte, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

func readStrictJSONFile(path string, maxBytes int, value any) error {
	data, err := readBoundedRegularFile(path, maxBytes)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return fmt.Errorf("read %q: %w", path, err)
	}
	if err := d.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("expected one JSON object in %q", path)
	}
	return nil
}

func writeCAState(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > maxCAStateSize {
		return fmt.Errorf("CA state %q exceeds %d bytes", path, maxCAStateSize)
	}
	return fileio.WriteFiles([]fileio.Output{{Path: path, Data: append(data, '\n'), Mode: 0600}})
}

func lockCAState(path string) (func(), error) {
	return lockCAStateContext(context.Background(), path)
}

func lockCAStateContext(ctx context.Context, path string) (func(), error) {
	return lockStateMode(ctx, path, false)
}

func lockStateMode(ctx context.Context, path string, shared bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := fileio.ValidateOutput(path); err != nil {
		return nil, err
	}
	lock := flock.New(path, flock.SetPermissions(0600))
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	acquire := lock.TryLockContext
	if shared {
		acquire = lock.TryRLockContext
	}
	locked, err := acquire(wait, 50*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("lock %q: %w", path, err)
	}
	if !locked {
		return nil, fmt.Errorf("another process is updating %q", path)
	}
	unlock := func() { _ = lock.Unlock() }
	if err := ctx.Err(); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}
