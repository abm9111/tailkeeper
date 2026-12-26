//go:build unix

package helpertest_test

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
)

// socketConn wraps one end of a socketpair as a net.Conn.
func socketConn(t *testing.T, fd int, name string) net.Conn {
	t.Helper()
	file := os.NewFile(uintptr(fd), name)
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatalf("wrap %s as a connection: %v", name, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// D13: the fake also runs over a real AF_UNIX socketpair, the transport the real
// helper has, and the result is the same: an applied result whose signature Go
// verifies. A closed helper end is a plain end of stream there, with no reset.
func TestFakeOverARealSocketpair(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	goEnd, helperEnd := socketConn(t, fds[0], "go"), socketConn(t, fds[1], "helper")
	f := helpertest.New(t, helpertest.Approves)
	served := make(chan struct{})
	go func() {
		defer close(served)
		f.Serve(helperEnd, approver.ModeApprove)
	}()
	req := approver.ApproveRequest{Sealed: fakeSealed, MinAssurance: "session", PinnedKeyHash: f.PinnedHash()}
	report, err := approver.RunApprove(context.Background(), goEnd, req, nil, fakeTiming)
	if err != nil || report.Result.Outcome != "applied" {
		t.Fatalf("RunApprove = %+v, %v, want an applied result over the socketpair", report, err)
	}
	if _, err := approver.CheckResult(report.Keys, fakePlanID, fakeSealed, report.Result, fakeNow); err != nil {
		t.Fatalf("CheckResult = %v, want the signature to verify", err)
	}
	_ = goEnd.Close()
	<-served
}
