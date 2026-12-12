// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package truststore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	trustInspectTimeout = 30 * time.Second
	trustChangeTimeout  = 90 * time.Second
)

// Optional tools and their stores are discovered from the user's environment.
// Run them with mkcert's current privileges.
func runTrustTool(path string, args []string, input []byte) error {
	out, err := runTrustCommand(trustChangeTimeout, input, path, args...)
	label := filepath.Base(path)
	if len(args) > 0 {
		label += " " + args[0]
	}
	return commandError(label, out, err)
}

func runTrustCommand(timeout time.Duration, input []byte, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, args...)
	// Bound pipe draining even if a child of the tool still holds a pipe open.
	cmd.WaitDelay = 2 * time.Second
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("%w: %w", ctx.Err(), err)
	}
	return out, err
}

func trustCommandTimedOut(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, exec.ErrWaitDelay)
}

func binaryExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

var sudoWarningOnce sync.Once

func commandWithSudo(cmd ...string) *exec.Cmd {
	if u, err := user.Current(); err == nil && u.Uid == "0" {
		return exec.Command(cmd[0], cmd[1:]...)
	}
	if !binaryExists("sudo") {
		sudoWarningOnce.Do(func() {
			log.Println(`Warning: "sudo" is not available, and mkcert is not running as root. The (un)install operation might fail. ⚠️`)
		})
		return exec.Command(cmd[0], cmd[1:]...)
	}
	return exec.Command("sudo", append([]string{"--prompt=Sudo password:", "--"}, cmd...)...)
}

func commandError(name string, output []byte, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", WithDetail(name, strings.TrimSpace(string(output))), err)
}
