package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

func TestManagedCommandCancelsWhileWaitingForAuthorityLock(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	_, ok := managedTestCLI(t, root, nil)
	initial := ok("init", "--ecdsa").State
	config := filepath.Join(dir, "project.json")
	project := managed.Project{Version: 6, ID: "app", CA: "dev",
		Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}}
	if err := writeCAState(config, project); err != nil {
		t.Fatal(err)
	}
	store, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockCAState(filepath.Join(store.dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	command := managedCommand{action: "register", root: root, authority: "dev", config: config}
	done := make(chan error, 1)
	go func() { done <- command.execute(ctx, nil, nil, &managedReport{}) }()

	var result error
	select {
	case result = <-done:
		unlock()
	case <-time.After(2 * time.Second):
		unlock()
		t.Fatalf("canceled command stayed blocked until the authority lock was released: %v", <-done)
	}
	if !errors.Is(result, context.DeadlineExceeded) {
		t.Fatalf("expected a canceled lock wait, got %v", result)
	}
	after := ok("status").State
	if after.Revision != initial.Revision || len(after.ProjectIDs()) != 0 {
		t.Fatalf("canceled command modified the authority: %+v", after)
	}
}

func TestCancelWhileWaitingForOutputLockReleasesEarlierLock(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	// Use sibling directories so the acquisition order is deterministic.
	a, b = filepath.Join(a, "a.pem"), filepath.Join(b, "b.pem")
	if a > b {
		a, b = b, a
	}
	unlockB, err := fileio.LockPEMOutputs([]string{b})
	if err != nil {
		t.Fatal(err)
	}
	defer unlockB()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()
	unlock, err := fileio.LockPEMOutputsContext(ctx, []string{a, b})
	if unlock != nil {
		unlock()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected a canceled output lock wait, got %v", err)
	}
	probe, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	unlockA, err := fileio.LockPEMOutputsContext(probe, []string{a})
	if err != nil {
		t.Fatalf("canceled acquisition left the earlier output lock held: %v", err)
	}
	unlockA()
}
