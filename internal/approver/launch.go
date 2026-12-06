// How Go starts the helper (ruling C12, R8): from its bundle path, never through
// PATH or the environment, over one inherited socket, and only after its code
// signature has been checked by pid. This file holds what every system shares;
// the macOS launcher is launch_darwin.go, and every other system refuses.
package approver

import (
	"context"
	"net"
	posixpath "path"
	"sync"
)

// HelperIdentifier is the bundle identifier the helper is signed with: the
// designated requirement names it beside the Team ID (R8).
const HelperIdentifier = "dev.shadow.tailkeeper.approver"

// Process is one running helper: the connection to it, its process ID, and the two
// things a session does to it at the end. Kill is idempotent; Wait reaps the child
// and returns the same answer however often it is called.
type Process struct {
	Conn net.Conn
	PID  int

	kill   func()
	wait   func() (int, error)
	stderr func() string

	killOnce sync.Once
	waitOnce sync.Once
	code     int
	err      error
}

// NewProcess builds a Process over a connection, for a fake launcher: kill and wait
// stand in for the signal and the reaping, and either may be nil.
func NewProcess(conn net.Conn, pid int, kill func(), wait func() (exitCode int, err error)) *Process {
	return &Process{Conn: conn, PID: pid, kill: kill, wait: wait}
}

// Kill stops the helper. It is safe to call from any goroutine, before or after
// Wait, and any number of times: the signal is sent once.
func (p *Process) Kill() {
	p.killOnce.Do(func() {
		if p.kill != nil {
			p.kill()
		}
	})
}

// Wait reaps the child and returns its exit code (-1 when a signal ended it). The
// first call waits; later calls return what the first returned.
func (p *Process) Wait() (exitCode int, err error) {
	p.waitOnce.Do(func() {
		if p.wait != nil {
			p.code, p.err = p.wait()
		}
	})
	return p.code, p.err
}

// Stderr returns what the helper wrote to its standard error, at most 1 KiB, with
// every character that does not print visibly shown as an escape. A fake has none.
// It is complete once Wait has returned.
func (p *Process) Stderr() string {
	if p.stderr == nil {
		return ""
	}
	return p.stderr()
}

// Launcher starts one helper session. The app's launcher is NewExecLauncher; tests
// and the Go fake helper give their own.
type Launcher interface {
	Start(ctx context.Context, mode Mode) (*Process, error)
}

// LauncherFactory makes a Launcher for the configured helper path and Team ID.
type LauncherFactory func(helperPath, teamID string) Launcher

// ExecutablePath is the helper's executable inside its bundle.
func ExecutablePath(helperPath string) string {
	return posixpath.Join(helperPath, "Contents", "MacOS", "approver")
}

// ExitReason says in a few words why the helper exits with code before it has said
// anything: the fixed codes of its launch (HostLoop and LaunchOrder). Any other
// code, including -1 for a signal, has no reason to give and returns "".
func ExitReason(code int) string {
	switch code {
	case 64:
		return "the helper refused how it was started (its arguments or its channel)"
	case 65:
		return "the helper could not speak the protocol over its channel"
	case 66:
		return "the helper is not signed for use (it carries no Team ID)"
	case 70:
		return "the helper could not open its lock files"
	case 1:
		return "the helper could not move its keys to this security epoch"
	}
	return ""
}
