package approval_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// testPlanID and otherPlanID are the made-up plan IDs the approval sessions are
// keyed by, setupSession and strangerSession the names of a setup session and of one
// never started, and testTeam the made-up Team ID the launcher factory is given and
// ignores.
const (
	testPlanID      = "0123456789ab"
	otherPlanID     = "ba9876543210"
	setupSession    = "setup"
	strangerSession = "none"
	testTeam        = "ABCDE12345"
)

// testSealed is a sealed plan as the executor writes it, cut to the members the
// fake helper reads.
var testSealed = []byte(`{"digest":"sha256:00","id":"0123456789ab","steps":[{"args":{"device":"nAAAA11CNTRL","tags":["tag:ci"]}}],"version":2}`)

// testTiming gives every wait room for a loaded machine; a test that wants a bound
// to run out sets it short.
var testTiming = approver.Timing{Hello: 5 * time.Second, ResultBound: 30 * time.Second, CancelWait: 5 * time.Second}

// manualAfter is the After a test injects: every channel it makes fires only when
// the test fires its duration, so the timeouts the service waits on are the test's
// to decide.
type manualAfter struct {
	mu      sync.Mutex
	waiting map[time.Duration][]chan time.Time
}

func (m *manualAfter) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.waiting == nil {
		m.waiting = map[time.Duration][]chan time.Time{}
	}
	m.waiting[d] = append(m.waiting[d], ch)
	return ch
}

// fire waits until something is waiting on d and then fires every channel made for
// it.
func (m *manualAfter) fire(t *testing.T, d time.Duration) {
	t.Helper()
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.waiting[d]) > 0
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ch := range m.waiting[d] {
		ch <- time.Now()
	}
	m.waiting[d] = nil
}

// armed waits until something is waiting on d, and fires nothing. A test uses it to
// know that a call has reached the wait it makes on the pending time.
func (m *manualAfter) armed(t *testing.T, d time.Duration) {
	t.Helper()
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.waiting[d]) > 0
	})
}

// waitFor polls cond for five seconds. It waits for something the test cannot
// block on: a frame the fake helper has read.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("the condition did not hold within five seconds")
		}
		time.Sleep(time.Millisecond)
	}
}

// clock is a test's clock.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// launcherFunc is a launcher made of a function.
type launcherFunc func(ctx context.Context, mode approver.Mode) (*approver.Process, error)

func (f launcherFunc) Start(ctx context.Context, mode approver.Mode) (*approver.Process, error) {
	return f(ctx, mode)
}

// newService makes a service over the fake helper, closed when the test ends. The
// options may be changed before it is made.
func newService(t *testing.T, f *helpertest.Fake, change func(*approval.Options)) (*approval.Service, *manualAfter) {
	t.Helper()
	after := &manualAfter{}
	o := approval.Options{NewLauncher: f.Factory(), Timing: testTiming, After: after.after}
	if change != nil {
		change(&o)
	}
	svc := approval.New(o)
	t.Cleanup(svc.Close)
	return svc, after
}

// request is an approval request for key over the shared test plan.
func request(f *helpertest.Fake, key string) approval.ApproveRequest {
	return approval.ApproveRequest{
		Key:           key,
		HelperPath:    "/unused",
		TeamID:        testTeam,
		PinnedKeyHash: f.PinnedHash(),
		Sealed:        testSealed,
		MinAssurance:  "session",
	}
}

// finRecord records what Finalize was given. Its finalize turns the helper's
// outcome into the plan's Context, and a denied or refused outcome into an error.
type finRecord struct {
	mu      sync.Mutex
	reports []approver.ApproveReport
	errs    []error
}

func (r *finRecord) finalize(rep approver.ApproveReport, runErr error) (plan.Plan, error) {
	r.mu.Lock()
	r.reports = append(r.reports, rep)
	r.errs = append(r.errs, runErr)
	r.mu.Unlock()
	if runErr != nil {
		return plan.Plan{}, runErr
	}
	if rep.Result.Outcome == "denied" {
		return plan.Plan{}, tkerr.New(tkerr.ApprovalDenied, "the approval was denied", "approve the plan again")
	}
	return plan.Plan{ID: testPlanID, Context: rep.Result.Outcome}, nil
}

func (r *finRecord) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reports)
}

func (r *finRecord) report(i int) (approver.ApproveReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reports[i], r.errs[i]
}

// background is a context that ends on its own, so a test that hangs fails.
func background(t *testing.T) context.Context {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(stop)
	return ctx
}

// blockWrites makes the fake hold its write until the returned release is called,
// so the session stays running for as long as a test wants. The hold also ends
// when the test does, before the service is closed, so a test that fails early
// cannot leave a session that Close would wait for.
func blockWrites(t *testing.T, f *helpertest.Fake) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	var once sync.Once
	f.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		select {
		case <-gate:
		case <-t.Context().Done():
		}
		return 200, "applied"
	}
	return func() { once.Do(func() { close(gate) }) }
}

// A request starts one helper session, runs it, and Finalize turns its result into
// the plan the waiter gets.
func TestApproveRunsOneSessionAndFinalizes(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	svc, _ := newService(t, f, nil)
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	got, err := sess.Wait(background(t), 0)
	if err != nil || got.ID != testPlanID || got.Context != "applied" {
		t.Fatalf("Wait = %+v, %v, want the applied plan", got, err)
	}
	if rec.calls() != 1 {
		t.Fatalf("Finalize ran %d times, want 1", rec.calls())
	}
	rep, runErr := rec.report(0)
	if runErr != nil || !rep.ApproveSent || !rep.HasResult || len(rep.Keys) != 1 {
		t.Fatalf("Finalize saw %+v, %v, want the sent approval with its result and keys", rep, runErr)
	}
	if sess.Running() {
		t.Fatal("Running = true after the session ended")
	}
	select {
	case <-sess.Done():
	default:
		t.Fatal("Done is not closed after the session ended")
	}
	if !slices.Equal(f.Launches(), []approver.Mode{approver.ModeApprove}) {
		t.Fatalf("launches = %v, want one approve session", f.Launches())
	}
}

// D12: a second request for a plan whose session is running joins it: one helper,
// one Finalize, and the second caller's Finalize is never called.
func TestApproveIsIdempotentPerKeyWhileLive(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	release := blockWrites(t, f)
	svc, _ := newService(t, f, nil)
	first, second := &finRecord{}, &finRecord{}
	one, err := svc.Approve(request(f, testPlanID), first.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	two, err := svc.Approve(request(f, testPlanID), second.finalize)
	if err != nil {
		t.Fatalf("the second Approve = %v", err)
	}
	if !sameSession(one, two) {
		t.Fatal("a second request for a live key started a second session")
	}
	other, err := svc.Approve(request(f, otherPlanID), first.finalize)
	if err != nil || sameSession(other, one) {
		t.Fatalf("a request for another key = %v, %v, want a session of its own", other, err)
	}
	release()
	if _, err := one.Wait(background(t), 0); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	if _, err := other.Wait(background(t), 0); err != nil {
		t.Fatalf("Wait for the other = %v", err)
	}
	if second.calls() != 0 || first.calls() != 2 {
		t.Fatalf("Finalize ran %d times for the first caller and %d for the second, want 2 (one per session) and 0", first.calls(), second.calls())
	}
	if len(f.Launches()) != 2 {
		t.Fatalf("launches = %v, want one per key", f.Launches())
	}
}

// Finalize runs when the session ends even if nobody waits, and the outcome is
// found by a lookup.
func TestFinalizeRunsWithNobodyWaiting(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	svc, _ := newService(t, f, nil)
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	<-sess.Done()
	if rec.calls() != 1 {
		t.Fatalf("Finalize ran %d times with nobody waiting, want 1", rec.calls())
	}
	found, ok := svc.LookupApprove(testPlanID)
	if !ok || !sameSession(found, sess) {
		t.Fatalf("LookupApprove = %v, %v, want the finished session", found, ok)
	}
	if got, err := found.Wait(background(t), 0); err != nil || got.Context != "applied" {
		t.Fatalf("Wait on the finished session = %+v, %v, want its outcome", got, err)
	}
	if _, ok := svc.LookupApprove(otherPlanID); ok {
		t.Fatal("LookupApprove found a session for a key never used")
	}
}

// A helper that cannot be started reaches Finalize with the empty report and the
// launcher's error.
func TestLaunchFailureReachesFinalize(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	cause := tkerr.New(tkerr.ConfigInvalid, "the helper is not installed", "run setup_writes")
	svc, _ := newService(t, f, func(o *approval.Options) {
		o.NewLauncher = func(string, string) approver.Launcher {
			return launcherFunc(func(context.Context, approver.Mode) (*approver.Process, error) { return nil, cause })
		}
	})
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	_, err = sess.Wait(background(t), 0)
	if !errors.Is(err, cause) {
		t.Fatalf("Wait = %v, want the launch error", err)
	}
	rep, runErr := rec.report(0)
	if !errors.Is(runErr, cause) || rep.ApproveSent || rep.HasResult || rep.Keys != nil {
		t.Fatalf("Finalize saw %+v, %v, want the empty report and the launch error", rep, runErr)
	}
}

// D14: a helper that dies before its first frame leaves an end of stream, and its
// exit code names why in the error.
func TestHelperThatDiesEarlyNamesItsExitCode(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	goEnd, helperEnd := helpertest.Pair(t)
	_ = helperEnd.Close()
	svc, _ := newService(t, f, func(o *approval.Options) {
		o.NewLauncher = func(string, string) approver.Launcher {
			return launcherFunc(func(context.Context, approver.Mode) (*approver.Process, error) {
				return approver.NewProcess(goEnd, 4343, nil, func() (int, error) { return 65, nil }), nil
			})
		}
	})
	sess, err := svc.Approve(request(f, testPlanID), (&finRecord{}).finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	_, err = sess.Wait(background(t), 0)
	e := tkerr.From(err)
	if e.Code != tkerr.ApprovalDenied || !strings.Contains(e.Message, "closed the connection without answering hello") ||
		!strings.Contains(e.Message, "the helper could not speak the protocol over its channel") {
		t.Fatalf("Wait = %v, want approval_denied naming the closed hello and exit code 65", err)
	}
}

// A cancel that beats the plan is not the helper's doing: the helper then exits
// because Go closed the channel, and its exit code is not offered as the reason.
func TestACancelBeforeThePlanIsSentKeepsItsOwnError(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	started, proceed := make(chan struct{}), make(chan struct{})
	svc, _ := newService(t, f, func(o *approval.Options) {
		inner := f.Factory()
		o.NewLauncher = func(path, team string) approver.Launcher {
			return launcherFunc(func(ctx context.Context, mode approver.Mode) (*approver.Process, error) {
				close(started)
				select {
				case <-proceed:
				case <-t.Context().Done():
				}
				proc, err := inner(path, team).Start(ctx, mode)
				if err != nil {
					return nil, err
				}
				return approver.NewProcess(proc.Conn, proc.PID, proc.Kill, func() (int, error) {
					_, _ = proc.Wait()
					return 65, nil
				}), nil
			})
		}
	})
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	<-started
	sess.Cancel()
	close(proceed)
	_, err = sess.Wait(background(t), 0)
	if !errors.Is(err, approver.ErrCancelled) || strings.Contains(err.Error(), "could not speak") {
		t.Fatalf("Wait = %v, want the cancel's own error with no exit reason", err)
	}
	if rep, _ := rec.report(0); rep.ApproveSent || rep.CancelSent || rep.HasResult {
		t.Fatalf("Finalize saw %+v, want nothing sent", rep)
	}
}

// A helper whose wait timed out is killed, and Finalize sees a timed-out report
// with no error, which is how approval_timeout is told from a cancel.
func TestTimedOutHelperIsKilled(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	var kills atomic.Int32
	svc, _ := newService(t, f, func(o *approval.Options) {
		o.Timing.ResultBound = 50 * time.Millisecond
		inner := f.Factory()
		o.NewLauncher = func(path, team string) approver.Launcher {
			return launcherFunc(func(ctx context.Context, mode approver.Mode) (*approver.Process, error) {
				proc, err := inner(path, team).Start(ctx, mode)
				if err != nil {
					return nil, err
				}
				return approver.NewProcess(proc.Conn, proc.PID, func() {
					kills.Add(1)
					proc.Kill()
				}, proc.Wait), nil
			})
		}
	})
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	if _, err := sess.Wait(background(t), 0); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	rep, runErr := rec.report(0)
	if runErr != nil || !rep.TimedOut || rep.CancelSent || rep.HasResult {
		t.Fatalf("Finalize saw %+v, %v, want a timed-out report with no cancel, no result and no error", rep, runErr)
	}
	if kills.Load() != 1 {
		t.Fatalf("the helper was killed %d times, want once", kills.Load())
	}
}

// C6: Close cancels every session the same way a cancelled call does, waits for the
// helpers' answers, and returns when they have ended.
func TestCloseCancelsEverySessionAndWaits(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	svc, _ := newService(t, f, nil)
	rec := &finRecord{}
	one, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	two, err := svc.Approve(request(f, otherPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	waitFor(t, func() bool {
		approves := 0
		for _, frame := range f.Received() {
			if frame.Kind == approver.KindApprove {
				approves++
			}
		}
		return approves == 2
	})
	svc.Close()
	for _, sess := range []*approval.Session[plan.Plan]{one, two} {
		if sess.Running() {
			t.Fatal("a session was still running after Close returned")
		}
	}
	if rec.calls() != 2 {
		t.Fatalf("Finalize ran %d times, want 2", rec.calls())
	}
	for i := range 2 {
		if rep, runErr := rec.report(i); runErr != nil || !rep.CancelSent || rep.Result.Outcome != "not_run" {
			t.Fatalf("Finalize saw %+v, %v, want a cancel answered with not_run", rep, runErr)
		}
	}
	svc.Close()
}

// A helper that ignores the cancel does not hold Close: once CancelWait has passed,
// the service's context ends, the process is killed and the session ends with the
// context's error.
func TestCloseKillsAHelperThatIgnoresTheCancel(t *testing.T) {
	f := helpertest.New(t, helpertest.IgnoresCancel)
	const cancelWait = 7 * time.Second
	var kills atomic.Int32
	svc, after := newService(t, f, func(o *approval.Options) {
		o.Timing.CancelWait = cancelWait
		inner := f.Factory()
		o.NewLauncher = func(path, team string) approver.Launcher {
			return launcherFunc(func(ctx context.Context, mode approver.Mode) (*approver.Process, error) {
				proc, err := inner(path, team).Start(ctx, mode)
				if err != nil {
					return nil, err
				}
				return approver.NewProcess(proc.Conn, proc.PID, func() {
					kills.Add(1)
					proc.Kill()
				}, proc.Wait), nil
			})
		}
	})
	rec := &finRecord{}
	sess, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	<-f.ApproveReceived()
	closed := make(chan struct{})
	go func() {
		svc.Close()
		close(closed)
	}()
	after.fire(t, cancelWait)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the cancel wait passed")
	}
	if sess.Running() {
		t.Fatal("the session was still running after Close returned")
	}
	if _, runErr := rec.report(0); !errors.Is(runErr, context.Canceled) {
		t.Fatalf("Finalize saw the error %v, want the service's context ending", runErr)
	}
	if kills.Load() == 0 {
		t.Fatal("the helper that ignored the cancel was not killed")
	}
}

// Once closed, the service refuses new sessions of both kinds.
func TestApproveAfterCloseRefuses(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	svc, _ := newService(t, f, nil)
	svc.Close()
	if _, err := svc.Approve(request(f, testPlanID), nil); tkerr.From(err).Code != tkerr.Internal {
		t.Fatalf("Approve after Close = %v, want a refusal", err)
	}
	setup := approval.SetupRequest{Key: testPlanID, HelperPath: "/unused", TeamID: testTeam, Body: approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: "T1234CNTRL"}}
	if _, err := svc.Setup(setup, nil); tkerr.From(err).Code != tkerr.Internal {
		t.Fatalf("Setup after Close = %v, want a refusal", err)
	}
	if len(f.Launches()) != 0 {
		t.Fatalf("launches = %v, want none", f.Launches())
	}
}

// A session that ended is replaced by a new one for the same key.
func TestANewSessionStartsAfterOneFinished(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	svc, _ := newService(t, f, nil)
	rec := &finRecord{}
	first, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	<-first.Done()
	second, err := svc.Approve(request(f, testPlanID), rec.finalize)
	if err != nil {
		t.Fatalf("the second Approve = %v", err)
	}
	<-second.Done()
	if sameSession(first, second) {
		t.Fatal("a finished session was joined instead of replaced")
	}
	if found, _ := svc.LookupApprove(testPlanID); !sameSession(found, second) {
		t.Fatal("LookupApprove does not return the newest session")
	}
	if len(f.Launches()) != 2 || rec.calls() != 2 {
		t.Fatalf("launches = %v and %d finalizes, want two of each", f.Launches(), rec.calls())
	}
}

// D12: a failed approval is remembered for the retention, with its code and its
// message, and then forgotten. A success, a stranger and a running session have no
// last attempt.
func TestLastAttemptKeepsAFailureAndExpires(t *testing.T) {
	f := helpertest.New(t, helpertest.Denies)
	now := &clock{now: time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)}
	svc, _ := newService(t, f, func(o *approval.Options) { o.Now = now.Now })
	sess, err := svc.Approve(request(f, testPlanID), (&finRecord{}).finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	if _, err := sess.Wait(background(t), 0); tkerr.From(err).Code != tkerr.ApprovalDenied {
		t.Fatalf("Wait = %v, want approval_denied", err)
	}
	got, ok := svc.LastAttempt(testPlanID)
	if !ok || got.Code != "approval_denied" || got.Message != "the approval was denied" || !got.At.Equal(now.Now()) {
		t.Fatalf("LastAttempt = %+v, %v, want the denial at the clock's time", got, ok)
	}
	if _, ok := svc.LastAttempt(otherPlanID); ok {
		t.Fatal("LastAttempt found a failure for a key never used")
	}
	now.advance(59 * time.Minute)
	if _, ok := svc.LastAttempt(testPlanID); !ok {
		t.Fatal("the failure was forgotten before the hour was out")
	}
	now.advance(2 * time.Minute)
	if _, ok := svc.LastAttempt(testPlanID); ok {
		t.Fatal("the failure was remembered past the hour")
	}
	if _, ok := svc.LookupApprove(testPlanID); ok {
		t.Fatal("LookupApprove still finds a session past the retention")
	}
}

// A success is not an attempt to report, and neither is a session still running.
func TestLastAttemptIsEmptyForASuccessAndARunningSession(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	release := blockWrites(t, f)
	svc, _ := newService(t, f, nil)
	sess, err := svc.Approve(request(f, testPlanID), (&finRecord{}).finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	if _, ok := svc.LastAttempt(testPlanID); ok {
		t.Fatal("LastAttempt reported a session that is still running")
	}
	release()
	if _, err := sess.Wait(background(t), 0); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	if _, ok := svc.LastAttempt(testPlanID); ok {
		t.Fatal("LastAttempt reported a success")
	}
}

// A setup session runs the same way: it can be waited for with the short pending
// time, detached from, and finished later by a cancel.
func TestSetupSessionPendingThenDone(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupHolds)
	svc, after := newService(t, f, nil)
	var finalized atomic.Int32
	fin := func(rep approver.SetupReport, runErr error) (approval.SetupOutcome, error) {
		finalized.Add(1)
		if runErr != nil || !rep.CancelSent || rep.Result.Refusal != "not_configured" {
			return approval.SetupOutcome{}, errors.New("unexpected setup report")
		}
		return approval.SetupOutcome{Tags: []string{"tag:ci"}}, nil
	}
	req := approval.SetupRequest{Key: setupSession, HelperPath: "/unused", TeamID: testTeam, Body: approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: "T1234CNTRL"}}
	sess, err := svc.Setup(req, fin)
	if err != nil {
		t.Fatalf("Setup = %v", err)
	}
	waited := make(chan error, 1)
	go func() {
		_, err := sess.Wait(background(t), approval.SetupPending)
		waited <- err
	}()
	after.fire(t, approval.SetupPending)
	if err := <-waited; !errors.Is(err, approval.ErrPending) {
		t.Fatalf("Wait = %v, want ErrPending after the setup pending time", err)
	}
	if !sess.Running() || finalized.Load() != 0 {
		t.Fatal("the setup ended when its caller left")
	}
	waitFor(t, func() bool { return len(f.Received()) == 2 })
	sess.Cancel()
	got, err := sess.Wait(background(t), 0)
	if err != nil || !slices.Equal(got.Tags, []string{"tag:ci"}) || finalized.Load() != 1 {
		t.Fatalf("Wait = %+v, %v with %d finalizes, want the outcome of the cancelled setup, once", got, err, finalized.Load())
	}
	if found, ok := svc.LookupSetup(setupSession); !ok || !sameSession(found, sess) {
		t.Fatalf("LookupSetup = %v, %v, want the session", found, ok)
	}
	if _, ok := svc.LookupSetup(strangerSession); ok {
		t.Fatal("LookupSetup found a setup never started")
	}
}

// A finished setup hands its keys, their pin and the tags to Finalize.
func TestSetupSessionFinalizesTheKeys(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupKeys)
	svc, _ := newService(t, f, nil)
	fin := func(rep approver.SetupReport, runErr error) (approval.SetupOutcome, error) {
		if runErr != nil {
			return approval.SetupOutcome{}, runErr
		}
		return approval.SetupOutcome{Keys: rep.Keys, KeySetHash: approver.KeySetHash(rep.Keys), Tags: []string{"tag:ci"}}, nil
	}
	req := approval.SetupRequest{Key: setupSession, HelperPath: "/unused", TeamID: testTeam, Body: approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: "T1234CNTRL"}}
	sess, err := svc.Setup(req, fin)
	if err != nil {
		t.Fatalf("Setup = %v", err)
	}
	got, err := sess.Wait(background(t), 0)
	if err != nil || got.KeySetHash != f.PinnedHash() || len(got.Keys) != 1 {
		t.Fatalf("Wait = %+v, %v, want the fake's keys and their pin", got, err)
	}
	if !slices.Equal(f.Launches(), []approver.Mode{approver.ModeSetup}) {
		t.Fatalf("launches = %v, want one setup session", f.Launches())
	}
}

// Two requests for one setup key are one session, and a nil Finalize returns what
// the run returned.
func TestSetupIsIdempotentPerKey(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupHolds)
	svc, _ := newService(t, f, nil)
	req := approval.SetupRequest{Key: setupSession, HelperPath: "/unused", TeamID: testTeam, Body: approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: "T1234CNTRL"}}
	one, err := svc.Setup(req, nil)
	if err != nil {
		t.Fatalf("Setup = %v", err)
	}
	two, err := svc.Setup(req, nil)
	if err != nil || !sameSession(one, two) {
		t.Fatalf("the second Setup = %v, %v, want the same session", two, err)
	}
	waitFor(t, func() bool { return len(f.Received()) == 2 })
	one.Cancel()
	if _, err := one.Wait(background(t), 0); err != nil {
		t.Fatalf("Wait = %v, want the nil Finalize to return the run's own (nil) error", err)
	}
	if len(f.Launches()) != 1 {
		t.Fatalf("launches = %v, want one", f.Launches())
	}
}

// The zero Options use the real launcher, the real clock and the real timers: a
// helper path that is not absolute is refused before anything runs, and the error
// reaches Finalize.
func TestNewDefaultsTheLauncherTheClockAndTheTimers(t *testing.T) {
	svc := approval.New(approval.Options{})
	t.Cleanup(svc.Close)
	req := approval.ApproveRequest{Key: testPlanID, HelperPath: "no-such.app", TeamID: testTeam, Sealed: testSealed, MinAssurance: "session"}
	rec := &finRecord{}
	sess, err := svc.Approve(req, rec.finalize)
	if err != nil {
		t.Fatalf("Approve = %v", err)
	}
	if _, err := sess.Wait(background(t), time.Minute); err == nil || errors.Is(err, approval.ErrPending) {
		t.Fatalf("Wait = %v, want the launcher's refusal", err)
	}
	if rec.calls() != 1 {
		t.Fatalf("Finalize ran %d times, want 1", rec.calls())
	}
}

// F1-1: the service gives the launcher factory the helper path and the Team ID of the
// request it was asked for, for an approval and for a setup. The values are not the
// ones the other tests use, so a service that blanks one, or puts a fixed one in its
// place, is seen.
func TestServicePassesTheRequestTeamIDAndPathToTheLauncher(t *testing.T) {
	const (
		requestPath = "/Applications/requested approver.app"
		requestTeam = "VWXYZ67890"
	)
	want := []helpertest.LauncherArgs{{HelperPath: requestPath, TeamID: requestTeam}}
	t.Run("an approval", func(t *testing.T) {
		f := helpertest.New(t, helpertest.Approves)
		svc, _ := newService(t, f, nil)
		req := request(f, testPlanID)
		req.HelperPath, req.TeamID = requestPath, requestTeam
		sess, err := svc.Approve(req, (&finRecord{}).finalize)
		if err != nil {
			t.Fatalf("Approve = %v", err)
		}
		if _, err := sess.Wait(background(t), 0); err != nil {
			t.Fatalf("Wait = %v", err)
		}
		if got := f.FactoryCalls(); !slices.Equal(got, want) {
			t.Fatalf("the launcher factory was given %v, want %v", got, want)
		}
	})
	t.Run("a setup", func(t *testing.T) {
		f := helpertest.New(t, helpertest.SetupKeys)
		svc, _ := newService(t, f, nil)
		req := approval.SetupRequest{Key: setupSession, HelperPath: requestPath, TeamID: requestTeam, Body: approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: "T1234CNTRL"}}
		sess, err := svc.Setup(req, nil)
		if err != nil {
			t.Fatalf("Setup = %v", err)
		}
		if _, err := sess.Wait(background(t), 0); err != nil {
			t.Fatalf("Wait = %v", err)
		}
		if got := f.FactoryCalls(); !slices.Equal(got, want) {
			t.Fatalf("the launcher factory was given %v, want %v", got, want)
		}
	})
}
