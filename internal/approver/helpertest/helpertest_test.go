package helpertest_test

import (
	"bytes"
	"context"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// fakePlanID, fakeDevice and fakeTag are the made-up plan, device and tag the
// sealed plan below names.
const (
	fakePlanID = "0123456789ab"
	fakeDevice = "nAAAA11CNTRL"
	fakeTag    = "tag:ci"
)

// fakeSealed is a sealed plan as the executor writes it, cut to the members the
// fake reads: the ID, and the device and tags of the first step's arguments.
var fakeSealed = []byte(`{"digest":"sha256:00","id":"0123456789ab","steps":[{"args":{"device":"nAAAA11CNTRL","tags":["tag:ci"]}}],"version":2}`)

// fakeTiming bounds every wait, so a script that goes wrong fails in two seconds.
var fakeTiming = approver.Timing{Hello: 2 * time.Second, ResultBound: 2 * time.Second, CancelWait: 2 * time.Second}

var fakeNow = time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)

// fakeRun is one approval run against a fake.
type fakeRun struct {
	report approver.ApproveReport
	err    error
	conn   net.Conn
}

// approveOver starts one session of f and runs RunApprove over it, pinned to the
// fake's own keys unless pin is given. The connection is closed when it returns.
func approveOver(t *testing.T, f *helpertest.Fake, cancel <-chan struct{}, timing approver.Timing, pin string) fakeRun {
	t.Helper()
	proc, err := f.Factory()("/unused", "ABCDE12345").Start(context.Background(), approver.ModeApprove)
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	defer func() {
		_ = proc.Conn.Close()
		proc.Kill()
		_, _ = proc.Wait()
	}()
	if pin == "" {
		pin = f.PinnedHash()
	}
	req := approver.ApproveRequest{Sealed: fakeSealed, MinAssurance: "session", PinnedKeyHash: pin}
	report, err := approver.RunApprove(context.Background(), proc.Conn, req, cancel, timing)
	return fakeRun{report: report, err: err, conn: proc.Conn}
}

// kinds returns the kind of every frame the fake received.
func kinds(f *helpertest.Fake) []approver.Kind {
	var out []approver.Kind
	for _, frame := range f.Received() {
		out = append(out, frame.Kind)
	}
	return out
}

// cancelOnApprove closes cancel as soon as the fake holds the approve frame.
func cancelOnApprove(t *testing.T, f *helpertest.Fake) <-chan struct{} {
	t.Helper()
	cancel := make(chan struct{})
	go func() {
		select {
		case <-f.ApproveReceived():
			close(cancel)
		case <-t.Context().Done():
		}
	}()
	return cancel
}

// The fake signs the message Go verifies, with a key it reports: CheckResult turns
// the result into a session-assurance approval by the passcode key.
func TestFakeApprovesAndTheSignatureVerifiesInGo(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || !got.report.HasResult || got.report.Result.Outcome != "applied" || got.report.Result.Status != 200 {
		t.Fatalf("run = %+v, %v, want an applied result with status 200", got.report, got.err)
	}
	approval, err := approver.CheckResult(got.report.Keys, fakePlanID, fakeSealed, got.report.Result, fakeNow)
	if err != nil {
		t.Fatalf("CheckResult = %v, want the fake's signature to verify", err)
	}
	if approval.Approver != "touchid" || approval.Assurance != "session" || approval.PasswordAsPresence {
		t.Fatalf("approval = %+v, want a touchid session approval", approval)
	}
	if !slices.Equal(kinds(f), []approver.Kind{approver.KindHello, approver.KindApprove}) {
		t.Fatalf("the fake received %v, want hello and approve", kinds(f))
	}
	if !slices.Equal(f.Launches(), []approver.Mode{approver.ModeApprove}) {
		t.Fatalf("launches = %v, want one approve", f.Launches())
	}
}

// A biometric fake reports both keys, signs with the biometric one and earns
// presence.
func TestFakeBiometricKeyEarnsPresence(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	f.Class = approver.Biometric
	if got := f.Keys(); len(got) != 2 || got[0].Class != approver.Passcode || got[1].Class != approver.Biometric {
		t.Fatalf("Keys = %+v, want the passcode and the biometric key", got)
	}
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil {
		t.Fatalf("RunApprove = %v", got.err)
	}
	approval, err := approver.CheckResult(got.report.Keys, fakePlanID, fakeSealed, got.report.Result, fakeNow)
	if err != nil || approval.Assurance != "presence" {
		t.Fatalf("CheckResult = %+v, %v, want presence", approval, err)
	}
}

// R7: with the opt-in the fake signs the flagged message, reports the flag, and
// Go reads the passcode approval as presence with the flag recorded.
func TestFakeFlaggedMessageVerifiesAsPasswordAsPresence(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	f.PasswordAsPresence = true
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || !got.report.Result.PasswordAsPresence {
		t.Fatalf("run = %+v, %v, want the flag reported", got.report, got.err)
	}
	approval, err := approver.CheckResult(got.report.Keys, fakePlanID, fakeSealed, got.report.Result, fakeNow)
	if err != nil {
		t.Fatalf("CheckResult = %v, want the flagged signature to verify", err)
	}
	if approval.Assurance != "presence" || !approval.PasswordAsPresence {
		t.Fatalf("approval = %+v, want presence with password-as-presence", approval)
	}
}

// A deny carries no signature, so CheckResult returns no approval and no error.
func TestFakeDeniesWithoutASignature(t *testing.T) {
	f := helpertest.New(t, helpertest.Denies)
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || got.report.Result.Outcome != "denied" || len(got.report.Result.Signature) != 0 || got.report.Result.KeyClass != nil {
		t.Fatalf("run = %+v, %v, want a denied result with no signature and no key class", got.report, got.err)
	}
	approval, err := approver.CheckResult(got.report.Keys, fakePlanID, fakeSealed, got.report.Result, fakeNow)
	if err != nil || approval.Approver != "" {
		t.Fatalf("CheckResult = %+v, %v, want no approval and no error", approval, err)
	}
}

// Busy writes its result before it reads anything, so it records no frame.
func TestFakeBusyIsTheFirstFrame(t *testing.T) {
	f := helpertest.New(t, helpertest.Busy)
	f.RetryAfter = 45
	proc, err := f.Factory()("", "").Start(context.Background(), approver.ModeApprove)
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	hello, err := approver.Handshake(proc.Conn, fakeTiming)
	if err != nil || hello.Early == nil || hello.Early.Outcome != "refused" || hello.Early.Refusal != "busy" || hello.Early.RetryAfterSeconds != 45 {
		t.Fatalf("Handshake = %+v, %v, want an early busy refusal that says 45 seconds", hello, err)
	}
	_ = proc.Conn.Close()
	if _, err := proc.Wait(); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	if got := f.Received(); len(got) != 0 {
		t.Fatalf("the busy fake recorded %d frames, want none", len(got))
	}
}

// A helper that is not configured answers hello and then a refusal in place of
// its keys.
func TestFakeNotConfiguredIsAResultAfterHello(t *testing.T) {
	f := helpertest.New(t, helpertest.NotConfigured)
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || !got.report.HasResult || got.report.Result.Refusal != "not_configured" || got.report.ApproveSent {
		t.Fatalf("run = %+v, %v, want not_configured and no plan sent", got.report, got.err)
	}
	if !slices.Equal(kinds(f), []approver.Kind{approver.KindHello}) {
		t.Fatalf("the fake received %v, want only hello", kinds(f))
	}
}

// RefusesApprove answers the named refusal and delay after it read the plan.
func TestFakeRefusesWithTheNamedRefusal(t *testing.T) {
	f := helpertest.New(t, helpertest.RefusesApprove)
	f.Refusal, f.RetryAfter = "rate_limited", 120
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || got.report.Result.Outcome != "refused" || got.report.Result.Refusal != "rate_limited" ||
		got.report.Result.RetryAfterSeconds != 120 || !got.report.ApproveSent {
		t.Fatalf("run = %+v, %v, want a rate_limited refusal that says 120 seconds, after the plan", got.report, got.err)
	}
}

// Holds says nothing until Go cancels, then answers not_run with no signature.
func TestFakeHoldsUntilCancelThenNotRun(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	got := approveOver(t, f, cancelOnApprove(t, f), fakeTiming, "")
	if got.err != nil || !got.report.CancelSent || got.report.Result.Outcome != "not_run" || len(got.report.Result.Signature) != 0 || got.report.Result.KeyClass != nil {
		t.Fatalf("run = %+v, %v, want a not_run result with no signature after one cancel", got.report, got.err)
	}
}

// CancelReceived stays open until the fake has read Go's cancel frame, and is closed after,
// so a test can wait for the cancel without sleeping.
func TestFakeCancelReceivedClosesWhenGoCancels(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	select {
	case <-f.CancelReceived():
		t.Fatal("CancelReceived is closed before any session ran")
	default:
	}
	got := approveOver(t, f, cancelOnApprove(t, f), fakeTiming, "")
	if got.err != nil || !got.report.CancelSent {
		t.Fatalf("run = %+v, %v, want one cancel sent", got.report, got.err)
	}
	select {
	case <-f.CancelReceived():
	case <-time.After(2 * time.Second):
		t.Fatal("CancelReceived is still open after the fake answered a cancel")
	}
}

// IgnoresCancel never answers: the wait after the cancel runs out.
func TestFakeIgnoringCancelNeverAnswers(t *testing.T) {
	f := helpertest.New(t, helpertest.IgnoresCancel)
	timing := fakeTiming
	timing.CancelWait = 100 * time.Millisecond
	got := approveOver(t, f, cancelOnApprove(t, f), timing, "")
	if got.err != nil || !got.report.CancelSent || !got.report.TimedOut || got.report.HasResult {
		t.Fatalf("run = %+v, %v, want the cancel sent and the wait timed out with no result", got.report, got.err)
	}
	if !slices.Equal(kinds(f), []approver.Kind{approver.KindHello, approver.KindApprove, approver.KindCancel}) {
		t.Fatalf("the fake received %v, want hello, approve and the cancel it ignored", kinds(f))
	}
}

// Silent never writes, not even hello, so the handshake runs out.
func TestFakeSilentNeverAnswersHello(t *testing.T) {
	f := helpertest.New(t, helpertest.Silent)
	timing := fakeTiming
	timing.Hello = 100 * time.Millisecond
	got := approveOver(t, f, nil, timing, "")
	if e := tkerr.From(got.err); e.Code != tkerr.ApprovalDenied {
		t.Fatalf("run = %+v, %v, want approval_denied when hello is never answered", got.report, got.err)
	}
}

// ApprovedNotRun signs the plan and still says not_run: the signature verifies and
// the outcome is that nothing was written.
func TestFakeApprovedNotRunSignsAndReportsNotRun(t *testing.T) {
	f := helpertest.New(t, helpertest.ApprovedNotRun)
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || got.report.Result.Outcome != "not_run" || got.report.Result.KeyClass == nil || *got.report.Result.KeyClass != approver.Passcode {
		t.Fatalf("run = %+v, %v, want not_run with the passcode key class", got.report, got.err)
	}
	approval, err := approver.CheckResult(got.report.Keys, fakePlanID, fakeSealed, got.report.Result, fakeNow)
	if err != nil || approval.Approver != "touchid" {
		t.Fatalf("CheckResult = %+v, %v, want the signature to verify", approval, err)
	}
}

// BadSignature is signed by a key Go never pinned, so CheckResult refuses it.
func TestFakeBadSignatureFailsCheckResult(t *testing.T) {
	f := helpertest.New(t, helpertest.BadSignature)
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || got.report.Result.Outcome != "applied" {
		t.Fatalf("run = %+v, %v, want an applied result to check", got.report, got.err)
	}
	_, err := approver.CheckResult(got.report.Keys, fakePlanID, fakeSealed, got.report.Result, fakeNow)
	if e := tkerr.From(err); e.Code != tkerr.SignatureInvalid {
		t.Fatalf("CheckResult = %v, want signature_invalid", err)
	}
}

// WrongKeys offers keys that are not the pinned ones: RunApprove refuses them
// before the plan is sent, so the fake never receives an approve frame.
func TestFakeWrongKeysFailCheckKeys(t *testing.T) {
	f := helpertest.New(t, helpertest.WrongKeys)
	got := approveOver(t, f, nil, fakeTiming, "")
	if e := tkerr.From(got.err); e.Code != tkerr.ApprovalDenied || got.report.ApproveSent {
		t.Fatalf("run = %+v, %v, want approval_denied with no plan sent", got.report, got.err)
	}
	<-f.Finished()
	if !slices.Equal(kinds(f), []approver.Kind{approver.KindHello}) {
		t.Fatalf("the fake received %v, want only hello", kinds(f))
	}
}

// ClosesAfterApprove reads the plan and closes: Go has sent it and has no result.
func TestFakeClosesAfterTheApproveFrame(t *testing.T) {
	f := helpertest.New(t, helpertest.ClosesAfterApprove)
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err == nil || !got.report.ApproveSent || got.report.HasResult {
		t.Fatalf("run = %+v, %v, want an error with the plan sent and no result", got.report, got.err)
	}
}

// A setup session answers with the fake's keys, and the fake read the setup body.
func TestFakeSetupReturnsKeys(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupKeys)
	proc, err := f.Factory()("", "").Start(context.Background(), approver.ModeSetup)
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	body := approver.SetupBody{Tags: []string{fakeTag}, TailnetID: "T1234CNTRL"}
	report, err := approver.RunSetup(context.Background(), proc.Conn, body, nil, fakeTiming)
	_ = proc.Conn.Close()
	if err != nil || !report.BodySent || report.HasResult {
		t.Fatalf("RunSetup = %+v, %v, want the keys", report, err)
	}
	if want := f.Keys(); len(report.Keys) != len(want) || !bytes.Equal(report.Keys[0].X963, want[0].X963) {
		t.Fatalf("keys = %+v, want %+v", report.Keys, want)
	}
	if !slices.Equal(f.Launches(), []approver.Mode{approver.ModeSetup}) {
		t.Fatalf("launches = %v, want one setup", f.Launches())
	}
	if len(f.Received()) != 2 || f.Received()[1].Kind != approver.KindSetup {
		t.Fatalf("the fake received %v, want hello and the setup body", kinds(f))
	}
}

// SetupRefuses answers the named refusal.
func TestFakeSetupRefuses(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupRefuses)
	f.Refusal = "rate_limited"
	proc, err := f.Factory()("", "").Start(context.Background(), approver.ModeSetup)
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	body := approver.SetupBody{Tags: []string{fakeTag}, TailnetID: "T1234CNTRL"}
	report, err := approver.RunSetup(context.Background(), proc.Conn, body, nil, fakeTiming)
	_ = proc.Conn.Close()
	if err != nil || !report.HasResult || report.Result.Refusal != "rate_limited" || report.Keys != nil {
		t.Fatalf("RunSetup = %+v, %v, want a rate_limited refusal and no keys", report, err)
	}
}

// SetupHolds waits for the cancel and then refuses, which is how a cancelled setup
// ends.
func TestFakeSetupHoldsUntilCancel(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupHolds)
	proc, err := f.Factory()("", "").Start(context.Background(), approver.ModeSetup)
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	cancel := make(chan struct{})
	go func() {
		for len(f.Received()) < 2 {
			select {
			case <-t.Context().Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
		close(cancel)
	}()
	body := approver.SetupBody{Tags: []string{fakeTag}, TailnetID: "T1234CNTRL"}
	report, err := approver.RunSetup(context.Background(), proc.Conn, body, cancel, fakeTiming)
	_ = proc.Conn.Close()
	if err != nil || !report.CancelSent || !report.HasResult || report.Result.Refusal != "not_configured" {
		t.Fatalf("RunSetup = %+v, %v, want the cancel sent and a not_configured refusal", report, err)
	}
}

// Every frame Go sent is recorded in order, and every launch with its mode.
func TestFakeRecordsEveryFrameGoSent(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	got := approveOver(t, f, cancelOnApprove(t, f), fakeTiming, "")
	if got.err != nil {
		t.Fatalf("RunApprove = %v", got.err)
	}
	want := []approver.Kind{approver.KindHello, approver.KindApprove, approver.KindCancel}
	if !slices.Equal(kinds(f), want) {
		t.Fatalf("the fake received %v, want %v", kinds(f), want)
	}
	body, err := approver.DecodeApprove(f.Received()[1])
	if err != nil || !bytes.Equal(body.Sealed, fakeSealed) {
		t.Fatalf("the recorded approve = %+v, %v, want the exact sealed bytes", body, err)
	}
	short := fakeTiming
	short.ResultBound = 50 * time.Millisecond
	if second := approveOver(t, f, nil, short, ""); second.err != nil || !second.report.TimedOut {
		t.Fatalf("the second run = %+v, %v, want a held session that times out", second.report, second.err)
	}
	if !slices.Equal(f.Launches(), []approver.Mode{approver.ModeApprove, approver.ModeApprove}) {
		t.Fatalf("launches = %v, want two approves", f.Launches())
	}
}

// The write hook runs once, with the facts read from the sealed plan, and its
// status and outcome are the result's.
func TestFakeWriteHookRunsOnceAndSetsTheOutcome(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	var calls atomic.Int32
	var seen helpertest.PlanFacts
	f.Write = func(_ context.Context, facts helpertest.PlanFacts) (int, string) {
		calls.Add(1)
		seen = facts
		return 412, "precondition_failed"
	}
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || got.report.Result.Outcome != "precondition_failed" || got.report.Result.Status != 412 {
		t.Fatalf("run = %+v, %v, want precondition_failed with status 412", got.report, got.err)
	}
	if calls.Load() != 1 {
		t.Fatalf("the write hook ran %d times, want 1", calls.Load())
	}
	if seen.ID != fakePlanID || seen.Device != fakeDevice || !slices.Equal(seen.Tags, []string{fakeTag}) || !bytes.Equal(seen.Sealed, fakeSealed) {
		t.Fatalf("the hook saw %+v, want the plan, device and tags in the sealed bytes", seen)
	}
}

// A Delay holds the answer back, and a cancel in that time ends it with not_run
// and no write.
func TestFakeDelayEndsWithNotRunOnCancel(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	f.Delay = time.Minute
	var calls atomic.Int32
	f.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		calls.Add(1)
		return 200, "applied"
	}
	got := approveOver(t, f, cancelOnApprove(t, f), fakeTiming, "")
	if got.err != nil || !got.report.CancelSent || got.report.Result.Outcome != "not_run" || calls.Load() != 0 {
		t.Fatalf("run = %+v, %v with %d writes, want not_run after the cancel and no write", got.report, got.err, calls.Load())
	}
}

// A Delay that runs out answers as Approves does.
func TestFakeDelayThenApproves(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	f.Delay = 50 * time.Millisecond
	got := approveOver(t, f, nil, fakeTiming, "")
	if got.err != nil || got.report.Result.Outcome != "applied" {
		t.Fatalf("run = %+v, %v, want applied after the delay", got.report, got.err)
	}
}

// Pair returns the two ends of one connection: what one writes the other reads.
func TestPairConnectsTheTwoEnds(t *testing.T) {
	goEnd, helperEnd := helpertest.Pair(t)
	go func() { _, _ = goEnd.Write([]byte("ping")) }()
	buf := make([]byte, 4)
	_ = helperEnd.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := helperEnd.Read(buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read %q, %v, want ping", buf, err)
	}
}

// An approval script started as a setup, or a setup script as an approval, is a
// test error, not a silent no-op: the test below checks it with a recording TB.
func TestFakeRefusesTheWrongMode(t *testing.T) {
	recorder := &recordingTB{TB: t}
	f := helpertest.New(recorder, helpertest.SetupKeys)
	goEnd, helperEnd := helpertest.Pair(t)
	f.Serve(helperEnd, approver.ModeApprove)
	_ = goEnd.Close()
	if recorder.errors.Load() != 1 {
		t.Fatalf("the fake reported %d errors for the wrong mode, want 1", recorder.errors.Load())
	}
	if _, err := approver.ReadFrame(goEnd); err == nil {
		t.Fatal("ReadFrame returned a frame, want the closed connection")
	}
}

// recordingTB counts the errors a fake reports instead of failing the test.
type recordingTB struct {
	testing.TB
	errors atomic.Int32
}

func (r *recordingTB) Errorf(string, ...any) { r.errors.Add(1) }

// A test that asserts what the app gave the launcher factory needs the fake to say
// it: one record per factory call, in order, and a copy the caller may change.
func TestFakeRecordsWhatEachFactoryCallWasGiven(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	if got := f.FactoryCalls(); len(got) != 0 {
		t.Fatalf("FactoryCalls = %v before any call, want none", got)
	}
	first := helpertest.LauncherArgs{HelperPath: "/Applications/first.app", TeamID: "ABCDE12345"}
	second := helpertest.LauncherArgs{HelperPath: "/Applications/second.app", TeamID: "VWXYZ67890"}
	_ = f.Factory()(first.HelperPath, first.TeamID)
	_ = f.Factory()(second.HelperPath, second.TeamID)
	got := f.FactoryCalls()
	if want := []helpertest.LauncherArgs{first, second}; !slices.Equal(got, want) {
		t.Fatalf("FactoryCalls = %v, want %v", got, want)
	}
	got[0].TeamID = "changed"
	if f.FactoryCalls()[0] != first {
		t.Error("changing the returned slice changed what the fake recorded")
	}
}
