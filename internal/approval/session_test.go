package approval_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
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
		if joined, joinErr := svc.Approve(request(f, testPlanID), rec.finalize); joinErr != nil || !sameSession(joined, sess) {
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

// sameSession reports whether two handles are on one helper session. Every call is given a
// handle of its own, so the handles differ; the session's done channel is shared.
func sameSession[T any](a, b *approval.Session[T]) bool { return a.Done() == b.Done() }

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

// waitResult is what one Wait returned.
type waitResult struct {
	got plan.Plan
	err error
}

// opening is an approval the fake helper holds, with the call that opened it already
// inside Wait. The window belongs to the call whose request started the session, and that
// call holds the session it was given; openHeldApproval waits until its Wait is armed on
// the pending time before it returns.
type opening struct {
	f        *helpertest.Fake
	svc      *approval.Service
	sess     *approval.Session[plan.Plan]
	rec      *finRecord
	endOpen  context.CancelFunc
	returned <-chan waitResult
}

// openHeldApproval starts an approval for the shared test plan and has its opening call
// wait for it under a context the test can end.
func openHeldApproval(t *testing.T, f *helpertest.Fake) opening {
	t.Helper()
	svc, after := newService(t, f, nil)
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	ctx, end := context.WithCancel(background(t))
	returned := make(chan waitResult, 1)
	go func() {
		got, err := sess.Wait(ctx, approval.DefaultPending)
		returned <- waitResult{got, err}
	}()
	after.armed(t, approval.DefaultPending)
	<-f.ApproveReceived()
	return opening{f: f, svc: svc, sess: sess, rec: rec, endOpen: end, returned: returned}
}

// joinAndLeave has a second call join the open session, wait on it and end its own
// context, and returns what that call's Wait returned.
func (o opening) joinAndLeave(t *testing.T) waitResult {
	t.Helper()
	joined, err := o.svc.Approve(request(o.f, testPlanID), o.rec.finalize)
	if err != nil || !sameSession(joined, o.sess) {
		t.Fatalf("a second Approve = %v, %v, want the open session", joined, err)
	}
	ctx, leave := context.WithCancel(background(t))
	returned := make(chan waitResult, 1)
	go func() {
		got, err := joined.Wait(ctx, 0)
		returned <- waitResult{got, err}
	}()
	leave()
	select {
	case r := <-returned:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the joined call's Wait did not return after its context ended")
		return waitResult{}
	}
}

// noCancelFrame fails the test when the fake reads a cancel frame within a short time.
// A cancel that was sent reaches the fake within milliseconds, so the bounded wait is
// what a test has to observe that none was.
func noCancelFrame(t *testing.T, f *helpertest.Fake) {
	t.Helper()
	select {
	case <-f.CancelReceived():
		t.Fatal("the helper read a cancel frame, but only the call that opened the window may send one")
	case <-time.After(300 * time.Millisecond):
	}
}

// R1-6 and R3-01: a plan_apply that joined an open window and is then cancelled stops
// waiting and says the approval is still pending. The window is the opening call's, so
// the helper hears nothing and the session goes on.
func TestJoinedWaiterCancelLeavesTheWindowOpen(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	o := openHeldApproval(t, f)
	if left := o.joinAndLeave(t); !errors.Is(left.err, approval.ErrPending) {
		t.Fatalf("the joined Wait = %+v, %v, want ErrPending", left.got, left.err)
	}
	noCancelFrame(t, f)
	if !o.sess.Running() || o.rec.calls() != 0 {
		t.Fatalf("running = %v with %d finalizes, want the session still running", o.sess.Running(), o.rec.calls())
	}
}

// The call that opened the window still closes it: when its context ends the helper
// reads one cancel frame and answers not_run, also after a joined call came and went.
func TestOpeningCallCancelClosesTheWindow(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	o := openHeldApproval(t, f)
	o.joinAndLeave(t)
	noCancelFrame(t, f)
	o.endOpen()
	select {
	case <-f.CancelReceived():
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not read a cancel frame after the opening call's context ended")
	}
	r := <-o.returned
	if r.err != nil || r.got.Context != "not_run" {
		t.Fatalf("the opening Wait = %+v, %v, want the not_run plan Finalize made", r.got, r.err)
	}
	rep, runErr := o.rec.report(0)
	if runErr != nil || !rep.CancelSent || rep.Result.Outcome != "not_run" {
		t.Fatalf("Finalize saw %+v, %v, want one cancel answered with not_run", rep, runErr)
	}
}

// leaves waits on s under a context that has already ended, so the call has left before it
// began, and returns what Wait returned.
func leaves[T any](t *testing.T, s *approval.Session[T]) (T, error) {
	t.Helper()
	ctx, leave := context.WithCancel(background(t))
	leave()
	return s.Wait(ctx, 0)
}

// F1-4 and F3-01: the call whose request created the session owns its cancel, whoever
// waits first. A call that joined, through a second Approve or through a lookup, is a
// joiner even when its Wait is the first the session gets: its context ending stops its
// wait with ErrPending and the helper hears nothing. The starter's context ending
// afterwards sends the one cancel and gets the not_run plan.
func TestRacingJoinerThatWaitsFirstCannotCancel(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	svc, _ := newService(t, f, nil)
	rec := &finRecord{}
	starter, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	approved, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil || !sameSession(approved, starter) {
		t.Fatalf("a second Approve = %v, %v, want the open session", approved, err)
	}
	looked, ok := svc.LookupApprove(testPlanID)
	if !ok || !sameSession(looked, starter) {
		t.Fatalf("LookupApprove = %v, %v, want the open session", looked, ok)
	}
	<-f.ApproveReceived()
	for name, joiner := range map[string]*approval.Session[plan.Plan]{"a second Approve": approved, "a lookup": looked} {
		if _, err := leaves(t, joiner); !errors.Is(err, approval.ErrPending) {
			t.Fatalf("the Wait of %s that came first = %v, want ErrPending", name, err)
		}
	}
	noCancelFrame(t, f)
	if !starter.Running() || rec.calls() != 0 {
		t.Fatalf("running = %v with %d finalizes, want the session still running", starter.Running(), rec.calls())
	}
	got, err := leaves(t, starter)
	if err != nil || got.Context != "not_run" {
		t.Fatalf("the starter's Wait = %+v, %v, want the not_run plan Finalize made", got, err)
	}
	select {
	case <-f.CancelReceived():
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not read a cancel frame after the starter's context ended")
	}
}

// The same holds for a setup: setup_writes called twice, or checked, is a joiner, and
// only the call that started the setup closes its window.
func TestRacingSetupJoinerThatWaitsFirstCannotCancel(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupHolds)
	svc, _ := newService(t, f, nil)
	req := approval.SetupRequest{Key: setupSession, HelperPath: "/unused", TeamID: testTeam, Body: approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: "T1234CNTRL"}}
	starter, err := svc.Setup(req, nil)
	if err != nil {
		t.Fatalf("Setup = %v", err)
	}
	joined, err := svc.Setup(req, nil)
	if err != nil || !sameSession(joined, starter) {
		t.Fatalf("a second Setup = %v, %v, want the open session", joined, err)
	}
	looked, ok := svc.LookupSetup(setupSession)
	if !ok || !sameSession(looked, starter) {
		t.Fatalf("LookupSetup = %v, %v, want the open session", looked, ok)
	}
	waitFor(t, func() bool { return len(f.Received()) == 2 })
	for name, joiner := range map[string]*approval.Session[approval.SetupOutcome]{"a second Setup": joined, "a lookup": looked} {
		if _, err := leaves(t, joiner); !errors.Is(err, approval.ErrPending) {
			t.Fatalf("the Wait of %s that came first = %v, want ErrPending", name, err)
		}
	}
	noCancelFrame(t, f)
	if !starter.Running() {
		t.Fatal("the setup ended when a joiner left")
	}
	if _, err := leaves(t, starter); err != nil {
		t.Fatalf("the starter's Wait = %v, want the setup the cancel ended", err)
	}
	select {
	case <-f.CancelReceived():
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not read a cancel frame after the starter's context ended")
	}
}
