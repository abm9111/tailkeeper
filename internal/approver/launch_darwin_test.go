//go:build darwin

package approver

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// launchTeamID is the made-up Team ID the launcher tests use.
const launchTeamID = "ABCDE12345"

// launchBound is the longest any launcher test waits on a child: a helper that does
// not do what the test expects fails the test in ten seconds, it never hangs it.
const launchBound = 10 * time.Second

// launchCtx is the context a test gives Start: it ends after launchBound, or with the
// test.
func launchCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), launchBound)
	t.Cleanup(stop)
	return ctx
}

// waitWithin reaps proc and returns its exit code, and ends the test when the child
// has not ended within launchBound. It kills the child first, so the goroutine that
// waits ends too.
func waitWithin(t *testing.T, proc *Process) (exitCode int, err error) {
	t.Helper()
	type ended struct {
		code int
		err  error
	}
	done := make(chan ended, 1)
	go func() {
		code, waitErr := proc.Wait()
		done <- ended{code, waitErr}
	}()
	select {
	case e := <-done:
		return e.code, e.err
	case <-time.After(launchBound):
		proc.Kill()
		t.Fatalf("the helper, pid %d, did not end within %v", proc.PID, launchBound)
		return 0, nil
	}
}

// echoBuild holds the helperecho binary, built once for the whole test run.
var echoBuild struct {
	once sync.Once
	data []byte
	err  error
}

// helperEchoBinary builds testdata/helperecho on the first call and returns its
// bytes, so each test copies a fresh executable into its own bundle. It skips the
// test when the go tool is not on PATH.
func helperEchoBinary(t *testing.T) []byte {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("skipping: the go tool is not on PATH: %v", err)
	}
	echoBuild.once.Do(func() {
		dir, err := os.MkdirTemp("", "helperecho")
		if err != nil {
			echoBuild.err = err
			return
		}
		defer func() { _ = os.RemoveAll(dir) }()
		built := filepath.Join(dir, "helperecho")
		if out, err := exec.Command("go", "build", "-o", built, "./testdata/helperecho").CombinedOutput(); err != nil {
			echoBuild.err = &buildError{err: err, output: string(out)}
			return
		}
		echoBuild.data, echoBuild.err = os.ReadFile(built)
	})
	if echoBuild.err != nil {
		t.Fatalf("build helperecho: %v", echoBuild.err)
	}
	return echoBuild.data
}

// buildError carries the output of a failed go build.
type buildError struct {
	err    error
	output string
}

func (e *buildError) Error() string { return e.err.Error() + "\n" + e.output }

// installBundle writes exe as the executable of a made-up helper bundle, whose
// name has a space in it, and returns the bundle path.
func installBundle(t *testing.T, exe []byte) string {
	t.Helper()
	bundle := filepath.Join(t.TempDir(), "tailkeeper Approver.app")
	if err := os.MkdirAll(filepath.Dir(ExecutablePath(bundle)), 0o700); err != nil {
		t.Fatalf("make the bundle: %v", err)
	}
	if err := os.WriteFile(ExecutablePath(bundle), exe, 0o700); err != nil {
		t.Fatalf("write the executable: %v", err)
	}
	return bundle
}

// echoLauncher is a launcher over a bundle that holds helperecho, with the
// recording code-signing runner run.
func echoLauncher(t *testing.T, run Runner) *execLauncher {
	t.Helper()
	return &execLauncher{helperPath: installBundle(t, helperEchoBinary(t)), teamID: launchTeamID, run: run}
}

// startEcho starts helperecho and registers its cleanup.
func startEcho(t *testing.T, l *execLauncher, mode Mode) *Process {
	t.Helper()
	proc, err := l.Start(launchCtx(t), mode)
	if err != nil {
		t.Fatalf("Start(%s) = %v, want a started helper", mode, err)
	}
	t.Cleanup(func() {
		proc.Kill()
		done := make(chan struct{})
		go func() {
			_, _ = proc.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(launchBound):
			t.Errorf("the helper, pid %d, did not end within %v of being killed", proc.PID, launchBound)
		}
		_ = proc.Conn.Close()
		if !pidGone(proc.PID) {
			t.Errorf("the helper, pid %d, is still there after the test", proc.PID)
		}
	})
	return proc
}

// readReport reads helperecho's one report line, a byte at a time so nothing after
// it is consumed, and parses its key=value fields.
func readReport(t *testing.T, conn net.Conn) map[string]string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, one); err != nil {
			t.Fatalf("read helperecho's report: %v (so far %q)", err, line)
		}
		if one[0] == '\n' {
			break
		}
		line = append(line, one[0])
	}
	report := map[string]string{}
	for _, field := range strings.Split(string(line), ";") {
		key, value, _ := strings.Cut(field, "=")
		report[key] = value
	}
	return report
}

// echoes writes text to the helper and requires exactly text back: anything the
// launcher had written before would come back ahead of it.
func echoes(t *testing.T, conn net.Conn, text string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(text)); err != nil {
		t.Fatalf("write to the helper: %v", err)
	}
	got := make([]byte, len(text))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read the echo: %v", err)
	}
	if string(got) != text {
		t.Fatalf("the helper echoed %q, want %q: bytes reached it before the test wrote", got, text)
	}
}

// pidGone reports whether no process, not even a zombie, has the pid any more.
func pidGone(pid int) bool {
	return syscall.Kill(pid, 0) == syscall.ESRCH
}

// firstPid reads the pid out of the first recorded codesign call, whose last
// argument it is.
func firstPid(t *testing.T, calls []recordedCall) int {
	t.Helper()
	if len(calls) == 0 {
		t.Fatal("codesign was never asked about a pid")
	}
	args := calls[0].args
	pid, err := strconv.Atoi(args[len(args)-1])
	if err != nil {
		t.Fatalf("the last argument of the first call, %q, is not a pid", args[len(args)-1])
	}
	return pid
}

// expectedChildFDs returns the descriptors in [0, 32) a child started by spawn is
// expected to hold: 0, 1, 2, descriptor 3 (the socketpair end), plus any descriptor
// in [4, 32) that the test process itself already inherited without close-on-exec.
// On macOS os/exec does not close descriptors Go's parent left unflagged (threat
// model R1-4; the real helper closes them itself), whereas snapshotting before
// launch still catches any descriptor spawn or socketPair opens without close-on-exec.
func expectedChildFDs() string {
	fds := []string{"0", "1", "2", "3"}
	for fd := 4; fd < 32; fd++ {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err == nil && flags&unix.FD_CLOEXEC == 0 {
			fds = append(fds, strconv.Itoa(fd))
		}
	}
	return strings.Join(fds, ",")
}

// C12: the child gets the socket as descriptor 3 and nothing else of ours: its
// descriptors are the three standard ones, the socket, and only whatever unflagged
// descriptors the test runner itself handed this process, so Go's own end of the
// pair, which is close-on-exec, did not follow it.
func TestDarwinLauncherPassesTheSocketAsDescriptorThree(t *testing.T) {
	wantFDs := expectedChildFDs()
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	proc := startEcho(t, echoLauncher(t, run.run), ModeApprove)
	report := readReport(t, proc.Conn)
	if report["socket"] != "true" || report["fds"] != wantFDs {
		t.Fatalf("the helper's report = %v, want a socket on descriptor 3 and descriptors %s only", report, wantFDs)
	}
	echoes(t, proc.Conn, "ping")
}

// The argv is the mode, and nothing else.
func TestDarwinLauncherArgvIsExactlyTheMode(t *testing.T) {
	for _, mode := range []Mode{ModeApprove, ModeSetup} {
		run := &fakeRunner{results: passingResults(runtimeFlags)}
		proc := startEcho(t, echoLauncher(t, run.run), mode)
		if got := readReport(t, proc.Conn)["argv"]; got != string(mode) {
			t.Fatalf("argv = %q, want %q", got, mode)
		}
	}
	run := &fakeRunner{}
	if _, err := echoLauncher(t, run.run).Start(launchCtx(t), Mode("settings")); err == nil {
		t.Fatal("Start accepted a mode that is neither approve nor setup")
	}
	if len(run.calls) != 0 {
		t.Fatalf("codesign ran %d times for a mode no helper has", len(run.calls))
	}
}

// R8: codesign is asked about the child's pid, once for the signature and once for
// the flags, while the child is alive and is ours, and nothing has been written
// to the helper by then: whatever Start wrote would echo ahead of the test's text.
func TestDarwinLauncherChecksThePidBeforeWritingAnything(t *testing.T) {
	var calls []recordedCall
	var alive bool
	var parent int
	results := passingResults(runtimeFlags)
	run := func(_ context.Context, path string, args []string) ([]byte, []byte, int, error) {
		calls = append(calls, recordedCall{path: path, args: append([]string(nil), args...)})
		if len(calls) == 1 {
			pid, _ := strconv.Atoi(args[len(args)-1])
			alive = syscall.Kill(pid, 0) == nil
			out, _ := exec.Command("/bin/ps", "-o", "ppid=", "-p", strconv.Itoa(pid)).Output()
			parent, _ = strconv.Atoi(strings.TrimSpace(string(out)))
		}
		result := results[len(calls)-1]
		return result.stdout, result.stderr, result.exitCode, result.err
	}
	proc := startEcho(t, echoLauncher(t, run), ModeApprove)
	requirement, err := HelperRequirement(launchTeamID, HelperIdentifier)
	if err != nil {
		t.Fatalf("HelperRequirement = %v", err)
	}
	pid := strconv.Itoa(proc.PID)
	want := []recordedCall{
		{path: CodesignPath, args: []string{"--verify", "-R=" + requirement, pid}},
		{path: CodesignPath, args: []string{"-d", "--verbose=2", pid}},
	}
	if len(calls) != 2 || calls[0].path != want[0].path || strings.Join(calls[0].args, " ") != strings.Join(want[0].args, " ") ||
		calls[1].path != want[1].path || strings.Join(calls[1].args, " ") != strings.Join(want[1].args, " ") {
		t.Fatalf("codesign was asked %+v, want %+v", calls, want)
	}
	if !alive || parent != os.Getpid() {
		t.Fatalf("at the check the pid was alive = %v with parent %d, want a live child of this process (%d)", alive, parent, os.Getpid())
	}
	readReport(t, proc.Conn)
	echoes(t, proc.Conn, "ping")
}

// A helper that fails the check is killed and reaped before the refusal comes
// back, and the flags are never read for it. The launcher waits for the kill for
// three seconds only: a launcher that no longer kills the child comes back after
// that wait and says the helper did not stop, so this test fails in a few seconds
// where it used to hang until the test binary's timeout.
func TestLauncherKillsTheChildWhenTheCheckFails(t *testing.T) {
	run := &fakeRunner{results: []runResult{{stderr: []byte("not satisfied\n"), exitCode: 3}}}
	l := echoLauncher(t, run.run)
	l.reapBound = 3 * time.Second
	proc, err := l.Start(launchCtx(t), ModeApprove)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "not the signed tailkeeper helper") {
		t.Fatalf("message %q does not name the unsigned helper", e.Message)
	}
	if strings.Contains(e.Message, "did not stop") {
		t.Fatalf("message %q says the child outlived the kill", e.Message)
	}
	if proc != nil {
		t.Fatal("Start returned a process for a helper that failed the check")
	}
	if len(run.calls) != 1 {
		t.Fatalf("codesign ran %d times, want 1: the flags of a refused helper are not read", len(run.calls))
	}
	if pid := firstPid(t, run.calls); !pidGone(pid) {
		t.Fatalf("the refused helper, pid %d, is still there", pid)
	}
}

// A helper that fails the check and stops when it is killed leaves the cause as it
// was. One that outlives the bounded wait is refused with the same code and hint, and
// the refusal says it did not stop. The connection is closed either way, and the
// helper was killed once.
func TestRefuseAfterKillSaysWhenTheHelperDidNotStop(t *testing.T) {
	cause := tkerr.New(tkerr.ApprovalDenied, "that is not the signed tailkeeper helper", helperCheckHint)
	for _, stops := range []bool{true, false} {
		goEnd, helperEnd := net.Pipe()
		defer func() { _ = helperEnd.Close() }()
		release := make(chan struct{})
		var kills int
		proc := NewProcess(goEnd, 4242, func() {
			kills++
			if stops {
				close(release)
			}
		}, func() (int, error) {
			<-release
			return -1, nil
		})
		err := refuseAfterKill(proc, cause, 100*time.Millisecond)
		if kills != 1 {
			t.Errorf("stops=%v: the helper was killed %d times, want once", stops, kills)
		}
		e := requireCode(t, err, tkerr.ApprovalDenied)
		if e.Hint != cause.Hint {
			t.Errorf("stops=%v: hint %q, want the cause's %q", stops, e.Hint, cause.Hint)
		}
		if said := strings.Contains(e.Message, "did not stop when it was killed"); said == stops {
			t.Errorf("stops=%v: message %q, want it to say the helper did not stop exactly when it did not", stops, e.Message)
		}
		if !stops {
			close(release)
		}
		_ = helperEnd.SetReadDeadline(time.Now().Add(launchBound))
		if _, readErr := helperEnd.Read(make([]byte, 1)); !errors.Is(readErr, io.EOF) {
			t.Errorf("stops=%v: the helper's end read %v, want the connection closed", stops, readErr)
		}
	}
}

// R8 with the real code-signing runner: an ad-hoc signed helper does not satisfy
// the production Developer ID requirement, so it is refused and killed. The only
// identity used is "-" (ad-hoc); the accept path with the production requirement
// needs a real Developer ID build and is the owner's acceptance row.
func TestDarwinLauncherRefusesAnAdHocHelperWithTheRealRunner(t *testing.T) {
	if _, err := os.Stat(CodesignPath); err != nil {
		t.Skipf("skipping: %s is not installed: %v", CodesignPath, err)
	}
	l := echoLauncher(t, nil)
	if out, err := exec.Command(CodesignPath, "-s", "-", "-i", HelperIdentifier, "-o", "runtime", ExecutablePath(l.helperPath)).CombinedOutput(); err != nil {
		t.Fatalf("codesign the stand-in ad-hoc: %v\n%s", err, out)
	}
	var calls []recordedCall
	l.run = func(ctx context.Context, path string, args []string) ([]byte, []byte, int, error) {
		calls = append(calls, recordedCall{path: path, args: append([]string(nil), args...)})
		return ExecRunner(ctx, path, args)
	}
	proc, err := l.Start(launchCtx(t), ModeApprove)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "not the signed tailkeeper helper") {
		t.Fatalf("message %q does not name the unsigned helper", e.Message)
	}
	if proc != nil {
		t.Fatal("Start returned a process for an ad-hoc signed helper")
	}
	if pid := firstPid(t, calls); !pidGone(pid) {
		t.Fatalf("the refused helper, pid %d, is still there", pid)
	}
}

// The path decides what runs, so it must be absolute and name a regular file: a
// relative path (which a working directory could redirect), a missing executable
// and a symlink to a real one are each refused before anything starts or any
// signature is checked.
func TestDarwinLauncherRefusesARelativePathAMissingExecutableAndASymlink(t *testing.T) {
	linked := installBundle(t, nil)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, helperEchoBinary(t), 0o700); err != nil {
		t.Fatalf("write the symlink target: %v", err)
	}
	if err := os.Remove(ExecutablePath(linked)); err != nil {
		t.Fatalf("remove the executable: %v", err)
	}
	if err := os.Symlink(target, ExecutablePath(linked)); err != nil {
		t.Fatalf("make the symlink: %v", err)
	}
	for _, tc := range []struct {
		name string
		path string
		code tkerr.Code
		said string
	}{
		{"relative", "tailkeeper Approver.app", tkerr.ConfigInvalid, "is not absolute"},
		{"missing", filepath.Join(t.TempDir(), "none.app"), tkerr.ApprovalDenied, "is not installed"},
		{"symlink", linked, tkerr.ApprovalDenied, "not a regular file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &fakeRunner{}
			l := &execLauncher{helperPath: tc.path, teamID: launchTeamID, run: run.run}
			proc, err := l.Start(launchCtx(t), ModeApprove)
			e := requireCode(t, err, tc.code)
			if !strings.Contains(e.Message, tc.said) {
				t.Fatalf("message %q does not say %q", e.Message, tc.said)
			}
			if proc != nil || len(run.calls) != 0 {
				t.Fatalf("a refused path started a process (%v) or ran codesign (%d calls)", proc, len(run.calls))
			}
		})
	}
}

// A Team ID that cannot make a requirement is refused before the helper is
// started: the executable here would leave a marker file if it ran.
func TestDarwinLauncherRefusesABadTeamID(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	script := "#!/bin/sh\n/usr/bin/touch " + marker + "\n"
	bundle := installBundle(t, []byte(script))
	for _, teamID := range []string{"", "abcde12345", `ABCDE1234"`} {
		run := &fakeRunner{}
		l := &execLauncher{helperPath: bundle, teamID: teamID, run: run.run}
		proc, err := l.Start(launchCtx(t), ModeApprove)
		e := requireCode(t, err, tkerr.ConfigInvalid)
		if !strings.Contains(e.Hint, "setup_writes") {
			t.Fatalf("hint %q for Team ID %q does not point at setup_writes", e.Hint, teamID)
		}
		if proc != nil || len(run.calls) != 0 {
			t.Fatalf("Team ID %q started a process (%v) or ran codesign (%d calls)", teamID, proc, len(run.calls))
		}
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the helper ran although its Team ID made no requirement")
	}
}

// The child's environment is empty, whatever ours holds, its directory is "/" and
// its standard input and output are /dev/null.
func TestDarwinLauncherStartsWithAnEmptyEnvironmentAndNoStandardIO(t *testing.T) {
	t.Setenv("TAILKEEPER_TEST_SENTINEL", "leaked")
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	proc := startEcho(t, echoLauncher(t, run.run), ModeApprove)
	report := readReport(t, proc.Conn)
	if report["env"] != "0" || report["cwd"] != "/" || report["stdin"] != "true" || report["stdout"] != "true" {
		t.Fatalf("the helper's report = %v, want no environment, directory /, and /dev/null for input and output", report)
	}
}

// The child leads a process group of its own, so a signal sent to ours (Ctrl-C at
// a terminal) does not reach it: the session cancels it with a frame.
func TestDarwinLauncherStartsTheHelperInItsOwnProcessGroup(t *testing.T) {
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	proc := startEcho(t, echoLauncher(t, run.run), ModeApprove)
	if got := readReport(t, proc.Conn)["leader"]; got != "true" {
		t.Fatalf("leader = %q, want the helper to lead its own process group", got)
	}
}

// What the helper writes to standard error is kept, and shown without invisible
// characters.
func TestDarwinLauncherCapturesTheHelpersStandardError(t *testing.T) {
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	proc := startEcho(t, echoLauncher(t, run.run), ModeApprove)
	readReport(t, proc.Conn)
	_ = proc.Conn.Close()
	if code, err := waitWithin(t, proc); code != 0 || err != nil {
		t.Fatalf("Wait = %d, %v, want a clean exit when the channel closes", code, err)
	}
	got := proc.Stderr()
	if !strings.Contains(got, "helperecho: started with approve") {
		t.Fatalf("Stderr = %q, want the helper's line", got)
	}
	if strings.ContainsAny(got, "\n\r") {
		t.Fatalf("Stderr = %q still holds a line break", got)
	}
}

// Only the first kilobyte of standard error is kept.
func TestDarwinLauncherCapsTheHelpersStandardError(t *testing.T) {
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	proc := startEcho(t, echoLauncher(t, run.run), ModeSetup)
	readReport(t, proc.Conn)
	_ = proc.Conn.Close()
	if _, err := waitWithin(t, proc); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	if got := proc.Stderr(); len(got) == 0 || len(got) > stderrCap {
		t.Fatalf("Stderr is %d bytes, want 1 to %d", len(got), stderrCap)
	}
}

// A helper's exit code reaches Wait as a number, not an error, so a session can
// name the reason.
func TestDarwinWaitReturnsTheHelpersExitCode(t *testing.T) {
	bundle := installBundle(t, []byte("#!/bin/sh\nexit 64\n"))
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	l := &execLauncher{helperPath: bundle, teamID: launchTeamID, run: run.run}
	proc := startEcho(t, l, ModeApprove)
	code, err := waitWithin(t, proc)
	if code != 64 || err != nil {
		t.Fatalf("Wait = %d, %v, want 64 and no error", code, err)
	}
	if ExitReason(code) == "" {
		t.Fatal("ExitReason(64) names no reason")
	}
}

// An executable that cannot be started is refused, with nothing left behind.
func TestDarwinLauncherRefusesAnExecutableThatCannotStart(t *testing.T) {
	bundle := installBundle(t, []byte("#!/bin/sh\n"))
	if err := os.Chmod(ExecutablePath(bundle), 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	run := &fakeRunner{}
	l := &execLauncher{helperPath: bundle, teamID: launchTeamID, run: run.run}
	proc, err := l.Start(launchCtx(t), ModeApprove)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "could not be started") || proc != nil || len(run.calls) != 0 {
		t.Fatalf("Start = %v, %v with %d codesign calls, want a refusal that says it could not be started", proc, e, len(run.calls))
	}
}

// Kill stops the child and Wait reaps it: no process is left under its pid, and a
// second Kill is harmless.
func TestDarwinKillReapsTheChild(t *testing.T) {
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	proc, err := echoLauncher(t, run.run).Start(launchCtx(t), ModeApprove)
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	defer func() { _ = proc.Conn.Close() }()
	readReport(t, proc.Conn)
	proc.Kill()
	proc.Kill()
	code, err := waitWithin(t, proc)
	if code != -1 || err != nil {
		t.Fatalf("Wait after Kill = %d, %v, want -1 (a signal) and no error", code, err)
	}
	if !pidGone(proc.PID) {
		t.Fatalf("pid %d is still there after Wait", proc.PID)
	}
}
