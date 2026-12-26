package approver

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// Kill signals once, however often and from however many goroutines it is called.
func TestProcessKillIsIdempotent(t *testing.T) {
	var kills atomic.Int32
	p := NewProcess(nil, 4242, func() { kills.Add(1) }, nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.Kill()
		}()
	}
	wg.Wait()
	p.Kill()
	if got := kills.Load(); got != 1 {
		t.Fatalf("the kill func ran %d times, want 1", got)
	}
}

// Wait reaps once and gives every later call the same answer.
func TestProcessWaitReapsOnceAndRepeatsItsAnswer(t *testing.T) {
	cause := errors.New("wait failed")
	waits := 0
	p := NewProcess(nil, 4242, nil, func() (int, error) {
		waits++
		return 70, cause
	})
	for range 3 {
		code, err := p.Wait()
		if code != 70 || !errors.Is(err, cause) {
			t.Fatalf("Wait = %d, %v, want 70 and the cause", code, err)
		}
	}
	if waits != 1 {
		t.Fatalf("the wait func ran %d times, want 1", waits)
	}
}

// A Process with no kill, no wait and no standard error is a fake that does
// nothing, and each of its methods says so quietly.
func TestProcessWithNothingBehindItIsHarmless(t *testing.T) {
	p := NewProcess(nil, 4242, nil, nil)
	p.Kill()
	if code, err := p.Wait(); code != 0 || err != nil {
		t.Fatalf("Wait = %d, %v, want 0 and no error", code, err)
	}
	if got := p.Stderr(); got != "" {
		t.Fatalf("Stderr = %q, want none", got)
	}
}

// D14: the helper's launch exit codes have plain reasons; any other code, and a
// signal's -1, have none.
func TestExitReasonNamesTheHelperExitCodes(t *testing.T) {
	for code, want := range map[int]string{
		64: "the helper refused how it was started (its arguments or its channel)",
		65: "the helper could not speak the protocol over its channel",
		66: "the helper is not signed for use (it carries no Team ID)",
		70: "the helper could not open its lock files",
		1:  "the helper could not move its keys to this security epoch",
	} {
		if got := ExitReason(code); got != want {
			t.Errorf("ExitReason(%d) = %q, want %q", code, got, want)
		}
	}
	for _, code := range []int{0, 2, 63, 67, 255, -1} {
		if got := ExitReason(code); got != "" {
			t.Errorf("ExitReason(%d) = %q, want none", code, got)
		}
	}
}

// The executable is the one inside the bundle, built from the bundle path alone.
func TestExecutablePathIsInsideTheBundle(t *testing.T) {
	got := ExecutablePath("/Applications/tailkeeper Approver.app")
	want := "/Applications/tailkeeper Approver.app/Contents/MacOS/approver"
	if got != want {
		t.Fatalf("ExecutablePath = %q, want %q", got, want)
	}
}
