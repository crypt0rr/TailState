//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crypt0rr/tailstate/internal/store"
)

// interruptCommand runs one command line in its own process, sends sig as soon
// as started reports true, and returns how the process ended.
func interruptCommand(t *testing.T, args []string, sig syscall.Signal, started func() bool) (syscall.WaitStatus, string) {
	t.Helper()
	encoded, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIHelperProcess$")
	command.Env = append(os.Environ(), "TAILSTATE_CLI_HELPER=1", "TAILSTATE_CLI_ARGS="+string(encoded))
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	for {
		select {
		case err := <-done:
			// The command finished before it could be interrupted.
			if err != nil {
				t.Fatalf("%v ended before the signal: %v output=%q", args, err, output.String())
			}
			return command.ProcessState.Sys().(syscall.WaitStatus), output.String()
		case <-time.After(time.Millisecond):
		}
		if started() {
			break
		}
	}
	if err := command.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatal(err)
	}
	<-done
	if ctx.Err() != nil {
		t.Fatalf("%v did not stop after %v: output=%q", args, sig, output.String())
	}
	return command.ProcessState.Sys().(syscall.WaitStatus), output.String()
}

// temporaryCopies lists the unfinished database copies in dir whose names start
// with prefix, with their journals.
func temporaryCopies(t *testing.T, dir, prefix string) []string {
	t.Helper()
	var found []string
	for _, name := range dirEntries(t, dir) {
		if strings.HasPrefix(name, prefix) {
			found = append(found, name)
		}
	}
	return found
}

// TestInterruptedAdminCommandsLeaveNoTemporaryFiles interrupts a real admin
// compact and admin backup process while it writes its copy of the database.
// The operator guarantee is that Ctrl-C (or a container stop) costs no disk
// space: the copy and its journal are gone, and the database is still usable.
// A machine fast enough to finish first must leave nothing behind either.
func TestInterruptedAdminCommandsLeaveNoTemporaryFiles(t *testing.T) {
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	_, st, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// 16 MiB, so that writing the copy takes much longer than noticing it. Many
	// small rows let SQLite stop soon after the interrupt.
	const rows = 4096
	db := commandDB(t, dataDir)
	if _, err := db.Exec("CREATE TABLE interrupt_probe(b BLOB)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO interrupt_probe WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?) SELECT zeroblob(4000) FROM n", rows); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		args   []string
		prefix string
		sig    syscall.Signal
	}{
		{name: "compact SIGINT", args: []string{"admin", "compact"}, prefix: ".tailstate-compact-", sig: syscall.SIGINT},
		{name: "compact SIGTERM", args: []string{"admin", "compact"}, prefix: ".tailstate-compact-", sig: syscall.SIGTERM},
		{name: "backup SIGINT", args: []string{"admin", "backup", "-out", filepath.Join(dataDir, "interrupted-1.db")}, prefix: ".tailstate-backup-", sig: syscall.SIGINT},
		{name: "backup SIGTERM", args: []string{"admin", "backup", "-out", filepath.Join(dataDir, "interrupted-2.db")}, prefix: ".tailstate-backup-", sig: syscall.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copying := func() bool { return len(temporaryCopies(t, dataDir, tc.prefix)) > 0 }
			status, output := interruptCommand(t, tc.args, tc.sig, copying)
			t.Logf("exit=%d output=%s", status.ExitStatus(), output)
			if left := temporaryCopies(t, dataDir, tc.prefix); len(left) != 0 {
				t.Fatalf("interrupted %s left %v", tc.name, left)
			}
			var count int
			if err := commandDB(t, dataDir).QueryRow("SELECT COUNT(*) FROM interrupt_probe").Scan(&count); err != nil || count != rows {
				t.Fatalf("database after an interrupted %s: rows=%d err=%v", tc.name, count, err)
			}
		})
	}
}

// TestInterruptedRekeyKeepsTheCurrentKey proves that an interrupted rotation
// exits with an error and leaves the database under the configured key, so the
// exit code tells the operator which key file applies. Another writer keeps the
// rotation waiting, so the signal always arrives before it can commit.
func TestInterruptedRekeyKeepsTheCurrentKey(t *testing.T) {
	dataDir := t.TempDir()
	configureCommandEnvironment(t, dataDir)
	_, st, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	newKey := writeReplacementKey(t, dataDir)
	path := filepath.Join(dataDir, "tailstate.db")
	db := commandDB(t, dataDir)
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	// Rekey watches for signals before it creates the service lock.
	locked := func() bool {
		_, err := os.Stat(path + ".lock")
		return err == nil
	}
	status, output := interruptCommand(t, []string{"admin", "rekey", "-new-key-file", newKey}, syscall.SIGINT, locked)
	if !status.Exited() || status.ExitStatus() != exitRuntime {
		t.Fatalf("interrupted rekey signaled=%t exit=%d output=%q", status.Signaled(), status.ExitStatus(), output)
	}
	if _, err := db.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	box, err := storeBoxFromCommandKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err = store.OpenExisting(path, box)
	if err != nil {
		t.Fatalf("database no longer opens with the configured key: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}
