//go:build darwin

package approver

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// stderrCap is how much of the helper's standard error is kept.
const stderrCap = 1024

// reapDelay bounds the wait for the helper's standard error to close after it
// exited, so a process it left holding the pipe cannot hold a session.
const reapDelay = 2 * time.Second

// defaultReapBound is how long Start waits for a helper it killed to be reaped. A
// killed process ends at once, so reaching the bound means the kill did not work.
const defaultReapBound = 5 * time.Second

// setupHint is what a caller can do about a helper that is not set up for use.
const setupHint = "run setup_writes to set up the Touch ID approver"

// execLauncher starts the helper from its bundle (C12). run is the code-signing
// runner: ExecRunner in production, a recording fake in tests.
type execLauncher struct {
	helperPath string
	teamID     string
	run        Runner
	reapBound  time.Duration // the wait for a killed helper to be reaped; zero is defaultReapBound
}

// NewExecLauncher returns the macOS launcher for the helper at helperPath, signed
// by teamID. It is the LauncherFactory the app uses.
func NewExecLauncher(helperPath, teamID string) Launcher {
	return &execLauncher{helperPath: helperPath, teamID: teamID, run: ExecRunner}
}

// cappedBuffer keeps the first stderrCap bytes written to it and drops the rest.
// Write never fails, so a talkative helper is never slowed or broken by it.
type cappedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := stderrCap - len(c.buf); room > 0 {
		c.buf = append(c.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// String is what was kept, with every invisible character shown as an escape.
func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return sanitize.String(string(c.buf), stderrCap)
}

// Start runs the helper in mode and checks its signature before anything is
// written to it. The path must be absolute and name a regular file, never a
// symlink; the Team ID must make a requirement; the child gets the socket as
// descriptor 3, an empty environment, "/" as its directory, no standard input or
// output and a process group of its own; then codesign is asked about the child's
// pid, and a failed check kills and reaps the child before it is refused. The wait
// for the kill is bounded: a child that outlives it is said so in the refusal, and
// Start returns instead of waiting on it for good.
func (l *execLauncher) Start(ctx context.Context, mode Mode) (*Process, error) {
	if mode != ModeApprove && mode != ModeSetup {
		return nil, tkerr.New(tkerr.Internal, "approver: the helper has no mode "+strconv.Quote(string(mode)), helperProtocolHint)
	}
	exe, err := l.executable()
	if err != nil {
		return nil, err
	}
	requirement, err := HelperRequirement(l.teamID, HelperIdentifier)
	if err != nil {
		return nil, tkerr.Wrap(tkerr.ConfigInvalid, err, tkerr.From(err).Message, setupHint)
	}
	proc, err := spawn(exe, mode)
	if err != nil {
		return nil, err
	}
	if err := CheckHelper(ctx, proc.PID, Expect{Requirement: requirement}, l.run); err != nil {
		return nil, refuseAfterKill(proc, err, l.reapLimit())
	}
	return proc, nil
}

// refuseAfterKill kills a helper that failed its check, waits at most bound for it to
// be reaped, closes the connection and returns cause. When the helper outlived the
// wait, the refusal says so, with cause's code and hint.
func refuseAfterKill(proc *Process, cause error, bound time.Duration) error {
	proc.Kill()
	stopped := reaped(proc, bound)
	_ = proc.Conn.Close()
	if stopped {
		return cause
	}
	refusal := tkerr.From(cause)
	return tkerr.Wrap(refusal.Code, cause, refusal.Message+", and it did not stop when it was killed", refusal.Hint)
}

// reapLimit is the bound on the wait for a killed helper.
func (l *execLauncher) reapLimit() time.Duration {
	if l.reapBound > 0 {
		return l.reapBound
	}
	return defaultReapBound
}

// reaped waits at most bound for proc to be reaped and reports whether it was.
func reaped(proc *Process, bound time.Duration) bool {
	done := make(chan struct{})
	go func() {
		_, _ = proc.Wait()
		close(done)
	}()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// executable returns the helper's executable if the configured path can be run: it
// is absolute, and the file exists and is a regular file. A symlink is not one,
// whatever it points at.
func (l *execLauncher) executable() (string, error) {
	if !filepath.IsAbs(l.helperPath) {
		return "", tkerr.New(tkerr.ConfigInvalid,
			"the Touch ID helper path "+strconv.Quote(sanitize.String(l.helperPath, 200))+" is not absolute", setupHint)
	}
	exe := ExecutablePath(l.helperPath)
	info, err := os.Lstat(exe)
	if err != nil {
		return "", tkerr.Wrap(tkerr.ApprovalDenied, err, "the Touch ID helper is not installed at the configured path", helperCheckHint)
	}
	if !info.Mode().IsRegular() {
		return "", tkerr.New(tkerr.ApprovalDenied, "the Touch ID helper's executable is not a regular file", helperCheckHint)
	}
	return exe, nil
}

// socketPair makes one AF_UNIX stream pair with both ends close-on-exec. The child
// gets its end as descriptor 3 by the dup2 that os/exec does, which clears the
// flag on the copy only, so Go's end can never reach a child, this one or another.
func socketPair() (goEnd, helperEnd *os.File, err error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, tkerr.Wrap(tkerr.Internal, err, "the channel to the Touch ID helper could not be made", helperProtocolHint)
	}
	return os.NewFile(uintptr(fds[0]), "approver-go"), os.NewFile(uintptr(fds[1]), "approver-helper"), nil //nolint:gosec // G115: a descriptor just returned by socketpair is a small non-negative number
}

// spawn starts exe with one inherited socket and returns the process. The check of
// its signature is the caller's, and comes before anything is written to Conn.
func spawn(exe string, mode Mode) (*Process, error) {
	goEnd, helperEnd, err := socketPair()
	if err != nil {
		return nil, err
	}
	var stderr cappedBuffer
	cmd := exec.Command(exe, string(mode)) //nolint:gosec // G204: exe is the absolute path of the installed helper and the one argument is a fixed mode; no shell runs
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.Stderr = &stderr
	cmd.ExtraFiles = []*os.File{helperEnd}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = reapDelay
	err = cmd.Start()
	_ = helperEnd.Close()
	if err != nil {
		_ = goEnd.Close()
		return nil, tkerr.Wrap(tkerr.ApprovalDenied, err, "the Touch ID helper could not be started", helperCheckHint)
	}
	conn, err := net.FileConn(goEnd)
	_ = goEnd.Close()
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, tkerr.Wrap(tkerr.Internal, err, "the channel to the Touch ID helper could not be used", helperProtocolHint)
	}
	return &Process{
		Conn:   conn,
		PID:    cmd.Process.Pid,
		kill:   func() { _ = cmd.Process.Kill() },
		wait:   func() (int, error) { return exitStatus(cmd.Wait()) },
		stderr: stderr.String,
	}, nil
}

// exitStatus turns what cmd.Wait returned into an exit code: a process that ran and
// exited non-zero (or was signalled, -1) is a code with no error, and so is one
// that exited cleanly but left its standard error open past reapDelay.
func exitStatus(err error) (int, error) {
	var exit *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay):
		return 0, nil
	case errors.As(err, &exit):
		return exit.ExitCode(), nil
	}
	return 0, err
}
