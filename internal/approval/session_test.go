package approval_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/plan"
)

// C5: a caller that has waited the pending time detaches with ErrPending, and the
// session goes on: Finalize has not run, and a later Wait gets the result. The
// pending time is fired by hand, so no real 30 seconds pass.
func TestWaitReturnsPendingAndTheSessionGoesOn(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	release := blockWrites(t, f)
	svc, after := newService(t, f, nil)
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	waited := make(chan error, 1)
	go func() {
		_, err := sess.Wait(background(t), approval.DefaultPending)
		waited <- err
	}()
	after.fire(t, approval.DefaultPending)
	if err := <-waited; !errors.Is(err, approval.ErrPending) {
		t.Fatalf("Wait = %v, want ErrPending", err)
	}
	if !sess.Running() || rec.calls() != 0 {
		t.Fatalf("running = %v with %d finalizes, want the session still running", sess.Running(), rec.calls())
	}
	release()
	got, err := sess.Wait(background(t), 0)
	if err != nil || got.Context != "applied" {
		t.Fatalf("the later Wait = %+v, %v, want the applied plan", got, err)
	}
	if rec.calls() != 1 {
		t.Fatalf("Finalize ran %d times, want exactly 1", rec.calls())
	}
}

// C6: a caller whose context ends cancels the session; the helper answers not_run
// and Wait returns what Finalize made of it.
func TestWaitContextCancelSendsCancelAndReturnsNotRun(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	svc, _ := newService(t, f, nil)
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	ctx, cancel := context.WithCancel(background(t))
	go func() {
		<-f.ApproveReceived()
		cancel()
	}()
	got, err := sess.Wait(ctx, 0)
	if err != nil || got.Context != "not_run" {
		t.Fatalf("Wait = %+v, %v, want the not_run plan Finalize made", got, err)
	}
	rep, runErr := rec.report(0)
	if runErr != nil || !rep.CancelSent || rep.Result.Outcome != "not_run" || len(rep.Result.Signature) != 0 {
		t.Fatalf("Finalize saw %+v, %v, want one cancel answered with not_run", rep, runErr)
	}
}

// A helper that does not answer the cancel leaves the session running: Wait gives
// up after CancelWait (fired by hand here, before the session's own, real, wait for
// the helper runs out half a second later) and returns the context's error.
func TestWaitContextCancelWithNoAnswerReturnsTheContextError(t *testing.T) {
	f := helpertest.New(t, helpertest.IgnoresCancel)
	const cancelWait = 500 * time.Millisecond
	svc, after := newService(t, f, func(o *approval.Options) { o.Timing.CancelWait = cancelWait })
	sess, err := svc.Approve(request(f, testPlanID), (&finRecord{}).finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	ctx, cancel := context.WithCancel(background(t))
	waited := make(chan error, 1)
	go func() {
		_, err := sess.Wait(ctx, 0)
		waited <- err
	}()
	<-f.ApproveReceived()
	cancel()
	after.fire(t, cancelWait)
	if err := <-waited; !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait = %v, want the context's error", err)
	}
	if !sess.Running() {
		t.Fatal("the session ended although its helper never answered")
	}
}

// The session's context is the service's, not the caller's: a caller that detached
// and then cancelled its own context changes nothing, and the session ends with
// the helper's real answer.
func TestSessionOutlivesTheRequestContext(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	release := blockWrites(t, f)
	svc, after := newService(t, f, nil)
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	ctx, cancel := context.WithCancel(background(t))
	waited := make(chan error, 1)
	go func() {
		_, err := sess.Wait(ctx, approval.DefaultPending)
		waited <- err
	}()
	after.fire(t, approval.DefaultPending)
	if err := <-waited; !errors.Is(err, approval.ErrPending) {
		t.Fatalf("Wait = %v, want ErrPending", err)
	}
	cancel()
	release()
	got, err := sess.Wait(background(t), 0)
	if err != nil || got.Context != "applied" {
		t.Fatalf("Wait = %+v, %v, want the applied plan: the session ended with its caller's context", got, err)
	}
	if rep, _ := rec.report(0); rep.CancelSent {
		t.Fatal("a cancel was sent for a caller that had already left")
	}
}

// Any number of goroutines may wait for one session: they get one answer, and
// Finalize runs once. The race detector watches.
func TestRaceTwoWaitersOneSession(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	release := blockWrites(t, f)
	svc, _ := newService(t, f, nil)
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	for range 2 {
		if joined, joinErr := svc.Approve(request(f, testPlanID), rec.finalize); joinErr != nil || joined != sess {
			t.Fatalf("a second Approve = %v, %v, want the same session", joined, joinErr)
		}
	}
	var wg sync.WaitGroup
	got := make([]plan.Plan, 4)
	errs := make([]error, 4)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = sess.Wait(background(t), 0)
		}()
	}
	release()
	wg.Wait()
	for i := range got {
		if errs[i] != nil || got[i].Context != "applied" {
			t.Fatalf("waiter %d got %+v, %v, want the applied plan", i, got[i], errs[i])
		}
	}
	if rec.calls() != 1 {
		t.Fatalf("Finalize ran %d times for four waiters, want 1", rec.calls())
	}
}

// Cancel is safe to call twice and after the session ended.
func TestCancelIsSafeAfterTheSessionEnded(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	svc, _ := newService(t, f, nil)
	sess, err := svc.Approve(request(f, testPlanID), (&finRecord{}).finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	<-sess.Done()
	sess.Cancel()
	sess.Cancel()
	if got, err := sess.Wait(background(t), time.Second); err != nil || got.Context != "applied" {
		t.Fatalf("Wait = %+v, %v, want the outcome of the ended session", got, err)
	}
}
