package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

func openRegular(path string) (*os.File, error) {
	if err := validateOutput(path); err != nil {
		return nil, err
	}
	return os.Open(path)
}

func readCAState(path string, value any) error {
	file, err := openRegular(path)
	if err != nil {
		return err
	}
	defer file.Close()
	d := json.NewDecoder(io.LimitReader(file, 1<<20))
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
	return writeFiles([]outputFile{{path: path, data: append(data, '\n'), mode: 0600}})
}

func lockCAState(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := validateOutput(path); err != nil {
		return nil, err
	}
	lock := flock.New(path, flock.SetPermissions(0600))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	locked, err := lock.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("lock %q: %w", path, err)
	}
	if !locked {
		return nil, fmt.Errorf("another process is updating %q", path)
	}
	return func() { _ = lock.Unlock() }, nil
}
