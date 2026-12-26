// Package helpertest is a fake of the Touch ID helper for tests of the Go side
// (spec section 6, decision D13). It speaks the helper's protocol with the same
// codec Go uses, so a test can run the approval and setup paths without a Mac,
// and each Behaviour is one fixed script: what the helper answers, in what order.
//
// The fake is no kinder than it has to be and no stricter than the real helper:
// it shares Go's codec, so a codec bug passes on both sides, and the Go-Swift
// corpus is what guards that. Its signing keys are software P-256 keys made in
// memory for the test; none is ever written anywhere.
package helpertest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/plan"
)

// Behaviour is one fixed script of the fake helper.
type Behaviour string

// The scripts. The first group answers an approval, the second a setup.
const (
	// Approves answers hello, sends its keys, reads the plan, waits Delay, runs the
	// Write hook, and returns the hook's outcome with a signature over the plan.
	Approves Behaviour = "approves"
	// Denies answers a denied result with no signature: the person pressed Deny.
	Denies Behaviour = "denies"
	// Busy writes `result refused busy` as its first frame and closes without
	// answering hello: another session holds the helper.
	Busy Behaviour = "busy"
	// NotConfigured answers hello and then `result refused not_configured`.
	NotConfigured Behaviour = "not_configured"
	// RefusesApprove reads the plan and refuses it with Refusal and RetryAfter.
	RefusesApprove Behaviour = "refuses_approve"
	// Holds reads the plan and says nothing until Go cancels (or closes), then
	// answers not_run: the popup is open and nobody is answering it.
	Holds Behaviour = "holds"
	// IgnoresCancel is Holds that never answers, even after a cancel.
	IgnoresCancel Behaviour = "ignores_cancel"
	// ApprovedNotRun signs the plan and returns not_run with the key class: the
	// person approved and the helper then could not write.
	ApprovedNotRun Behaviour = "approved_not_run"
	// BadSignature returns an applied result whose signature a key Go did not pin
	// made.
	BadSignature Behaviour = "bad_signature"
	// WrongKeys sends public keys that are not Keys(), then reads whatever follows.
	WrongKeys Behaviour = "wrong_keys"
	// ClosesAfterApprove reads the plan and closes the connection with no result.
	ClosesAfterApprove Behaviour = "closes_after_approve"
	// Silent reads and never writes, not even hello.
	Silent Behaviour = "silent"
	// SetupKeys answers a setup with its public keys.
	SetupKeys Behaviour = "setup_keys"
	// SetupRefuses answers a setup with `result refused <Refusal>`.
	SetupRefuses Behaviour = "setup_refuses"
	// SetupHolds reads the setup body and waits for a cancel, then refuses.
	SetupHolds Behaviour = "setup_holds"
)

// PlanFacts is what the fake read out of the sealed plan it was asked to approve.
type PlanFacts struct {
	ID, Device string
	Tags       []string
	Sealed     []byte
}

// Fake is one scripted helper. Set its exported fields before the first launch.
type Fake struct {
	Behaviour Behaviour
	// Refusal is the refusal name RefusesApprove and SetupRefuses answer with, and
	// RetryAfter the delay they report; empty is rate_limited for an approval and
	// not_configured for a setup.
	Refusal    string
	RetryAfter int
	// Class is the key that signs; empty is Passcode. Biometric adds a biometric
	// key to Keys().
	Class approver.KeyClass
	// PasswordAsPresence signs and reports the flagged message (R7).
	PasswordAsPresence bool
	// Delay is how long Approves waits before it answers. A cancel ends the wait
	// with not_run.
	Delay time.Duration
	// Write performs the write the helper would make, once, after the approval, and
	// returns the HTTP status and the outcome to report. Nil means 200 and applied.
	Write func(ctx context.Context, f PlanFacts) (status int, outcome string)

	t        testing.TB
	passcode *ecdsa.PrivateKey
	biometry *ecdsa.PrivateKey
	other    *ecdsa.PrivateKey

	mu        sync.Mutex
	received  []approver.Frame
	launches  []approver.Mode
	factories []LauncherArgs
	approved  chan struct{}
	finished  chan struct{}
	cancelled chan struct{}
	once      sync.Once
	approve   sync.Once
	cancel    sync.Once
	sessions  sync.WaitGroup
}

// New returns a fake with the given script and fresh software keys. The test
// fails if a session it started is still running when the test ends.
func New(t testing.TB, b Behaviour) *Fake {
	t.Helper()
	f := &Fake{Behaviour: b, t: t, approved: make(chan struct{}), finished: make(chan struct{}), cancelled: make(chan struct{})}
	for _, key := range []**ecdsa.PrivateKey{&f.passcode, &f.biometry, &f.other} {
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("helpertest: generate a key: %v", err)
		}
		*key = generated
	}
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() {
			f.sessions.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Errorf("helpertest: a %s session did not finish", f.Behaviour)
		}
	})
	return f
}

// class is the key class that signs.
func (f *Fake) class() approver.KeyClass {
	if f.Class == "" {
		return approver.Passcode
	}
	return f.Class
}

// signer is the private key of the signing class.
func (f *Fake) signer() *ecdsa.PrivateKey {
	if f.class() == approver.Biometric {
		return f.biometry
	}
	return f.passcode
}

// pinned is key as the helper reports it.
func pinned(class approver.KeyClass, key *ecdsa.PrivateKey) approver.PinnedKey {
	x963, err := key.PublicKey.Bytes()
	if err != nil {
		panic("helpertest: a generated P-256 key has no uncompressed form: " + err.Error())
	}
	return approver.PinnedKey{Class: class, X963: x963}
}

// Keys returns the public keys the fake reports: the passcode key, and the
// biometric key as well when Class is Biometric. They are what a test pins.
func (f *Fake) Keys() []approver.PinnedKey {
	keys := []approver.PinnedKey{pinned(approver.Passcode, f.passcode)}
	if f.class() == approver.Biometric {
		keys = append(keys, pinned(approver.Biometric, f.biometry))
	}
	return keys
}

// PinnedHash is the hash of Keys(), the value gate.approver.keySetHash holds.
func (f *Fake) PinnedHash() string { return approver.KeySetHash(f.Keys()) }

// Received returns every frame Go sent that the fake read, in order, across every
// session. Busy and Silent read nothing and record nothing.
func (f *Fake) Received() []approver.Frame {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]approver.Frame(nil), f.received...)
}

// Launches returns the mode of every session started, in order.
func (f *Fake) Launches() []approver.Mode {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]approver.Mode(nil), f.launches...)
}

// Finished is closed when the first session ends.
func (f *Fake) Finished() <-chan struct{} { return f.finished }

// ApproveReceived is closed when the fake has read its first approve frame, so a
// test of one session can cancel at the moment the plan is in the helper's hands
// without sleeping. It does not reopen for a second session.
func (f *Fake) ApproveReceived() <-chan struct{} { return f.approved }

// CancelReceived is closed when the fake has read its first cancel frame, so a test
// of a cancelled call can wait for Go's cancel without sleeping. It does not reopen
// for a second session.
func (f *Fake) CancelReceived() <-chan struct{} { return f.cancelled }

// LauncherArgs is what the app gave the launcher factory for one session: the helper
// path and the Team ID it was configured with.
type LauncherArgs struct{ HelperPath, TeamID string }

// FactoryCalls returns the arguments of every call the app made to Factory's
// function, in order, so a test can assert which helper path and Team ID the app
// asked a launcher for. The slice is a copy.
func (f *Fake) FactoryCalls() []LauncherArgs {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]LauncherArgs(nil), f.factories...)
}

// Factory returns the launcher factory the app takes. It records the helper path and
// the Team ID it is given (FactoryCalls) and otherwise ignores them: every Start
// makes a fresh loopback pair and runs one session of the script on its helper end.
func (f *Fake) Factory() approver.LauncherFactory {
	return func(helperPath, teamID string) approver.Launcher {
		f.mu.Lock()
		f.factories = append(f.factories, LauncherArgs{HelperPath: helperPath, TeamID: teamID})
		f.mu.Unlock()
		return launcher{f}
	}
}

// launcher is the fake's approver.Launcher.
type launcher struct{ f *Fake }

// Start begins one session. The process it returns kills the session by closing
// the helper's end, and waits for the session to end.
func (l launcher) Start(_ context.Context, mode approver.Mode) (*approver.Process, error) {
	f := l.f
	goEnd, helperEnd, err := newPair()
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.launches = append(f.launches, mode)
	pid := 4242 + len(f.launches)
	f.mu.Unlock()
	done := make(chan struct{})
	f.sessions.Add(1)
	go func() {
		defer f.sessions.Done()
		defer close(done)
		defer f.once.Do(func() { close(f.finished) })
		f.Serve(helperEnd, mode)
	}()
	kill := func() { _ = helperEnd.Close() }
	wait := func() (int, error) {
		<-done
		return 0, nil
	}
	return approver.NewProcess(goEnd, pid, kill, wait), nil
}

// record keeps a frame Go sent.
func (f *Fake) record(frame approver.Frame) {
	f.mu.Lock()
	f.received = append(f.received, frame)
	f.mu.Unlock()
	if frame.Kind == approver.KindCancel {
		f.cancel.Do(func() { close(f.cancelled) })
	}
}

// Serve runs one session of the script on conn, the helper's end of a connection,
// and closes it. Factory runs it on its own goroutine; a test may call it with a
// connection of its own, as the socketpair test does. A script started in the
// wrong mode (an approval script in a setup) is a test error.
func (f *Fake) Serve(conn net.Conn, mode approver.Mode) {
	defer closeConn(conn)
	want := approver.ModeApprove
	switch f.Behaviour {
	case SetupKeys, SetupRefuses, SetupHolds:
		want = approver.ModeSetup
	}
	if mode != want {
		f.t.Errorf("helpertest: the %s script was started in the %s mode", f.Behaviour, mode)
		return
	}
	switch f.Behaviour {
	case Busy:
		f.writeResult(conn, approver.ResultBody{Outcome: "refused", Refusal: "busy", RetryAfterSeconds: f.RetryAfter})
	case Silent:
		f.drain(conn)
	case SetupKeys, SetupRefuses, SetupHolds:
		f.serveSetup(conn)
	default:
		f.serveApprove(conn)
	}
}

// closeConn ends the helper's side without a reset. A helper that closes with
// Go's hello unread would, over TCP, reset the connection, and a reset discards
// the result already written on some systems (Windows). Closing the write side,
// reading until Go closes, and then closing keeps the result deliverable; over a
// socketpair the same steps are harmless.
func closeConn(conn net.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = io.Copy(io.Discard, conn)
	_ = conn.Close()
}

// next reads and records one frame; false means the connection ended.
func (f *Fake) next(conn net.Conn) (approver.Frame, bool) {
	frame, err := approver.ReadFrame(conn)
	if err != nil {
		return approver.Frame{}, false
	}
	f.record(frame)
	return frame, true
}

// drain reads and records frames until the connection ends.
func (f *Fake) drain(conn net.Conn) {
	for {
		if _, ok := f.next(conn); !ok {
			return
		}
	}
}

// untilCancel reads and records frames until a cancel arrives (true) or the
// connection ends (false).
func (f *Fake) untilCancel(conn net.Conn) bool {
	for {
		frame, ok := f.next(conn)
		if !ok {
			return false
		}
		if frame.Kind == approver.KindCancel {
			return true
		}
	}
}

// pause waits d for a cancel: it returns cancelled when one arrives first and
// alive false when the connection ends. A reader goroutine reads one frame at a
// time, and a read deadline in the past stops it when the wait is over, so none
// outlives the call.
func (f *Fake) pause(conn net.Conn, d time.Duration) (cancelled, alive bool) {
	type read struct {
		frame approver.Frame
		err   error
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		reads := make(chan read, 1)
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			frame, err := approver.ReadFrame(conn)
			reads <- read{frame, err}
		}()
		select {
		case <-timer.C:
			_ = conn.SetReadDeadline(time.Unix(1, 0))
			<-ended
			_ = conn.SetReadDeadline(time.Time{})
			return false, true
		case r := <-reads:
			if r.err != nil {
				return false, false
			}
			f.record(r.frame)
			if r.frame.Kind == approver.KindCancel {
				return true, true
			}
		}
	}
}

// write sends one frame; a connection Go already closed is not an error here.
func (f *Fake) write(conn net.Conn, frame approver.Frame) {
	_ = approver.WriteFrame(conn, frame)
}

// writeResult sends a result frame.
func (f *Fake) writeResult(conn net.Conn, body approver.ResultBody) {
	raw, err := plan.Canonical(body)
	if err != nil {
		f.t.Errorf("helpertest: encode a result: %v", err)
		return
	}
	f.write(conn, approver.Frame{Kind: approver.KindResult, Body: raw})
}

// writeKeys sends a public_keys frame.
func (f *Fake) writeKeys(conn net.Conn, keys []approver.PinnedKey) {
	bodies := make([]approver.PublicKeyBody, len(keys))
	for i, key := range keys {
		bodies[i] = approver.PublicKeyBody(key)
	}
	raw, err := plan.Canonical(bodies)
	if err != nil {
		f.t.Errorf("helpertest: encode the keys: %v", err)
		return
	}
	f.write(conn, approver.Frame{Kind: approver.KindPublicKeys, Body: raw})
}

// greet reads Go's hello and answers with the fake's, at this binary's epoch.
func (f *Fake) greet(conn net.Conn) bool {
	frame, ok := f.next(conn)
	if !ok {
		return false
	}
	if _, err := approver.DecodeHello(frame); err != nil {
		f.t.Errorf("helpertest: the first frame is not a hello: %v", err)
		return false
	}
	hello, err := approver.NewHello()
	if err != nil {
		f.t.Errorf("helpertest: build hello: %v", err)
		return false
	}
	f.write(conn, hello)
	return true
}

// refusal is the refusal name RefusesApprove and SetupRefuses use.
func (f *Fake) refusal(fallback string) string {
	if f.Refusal == "" {
		return fallback
	}
	return f.Refusal
}

// serveSetup is the setup scripts: hello, the setup body, then the script's answer.
func (f *Fake) serveSetup(conn net.Conn) {
	if !f.greet(conn) {
		return
	}
	frame, ok := f.next(conn)
	if !ok {
		return
	}
	if _, err := approver.DecodeSetup(frame); err != nil {
		f.t.Errorf("helpertest: the setup frame is not a setup body: %v", err)
		return
	}
	switch f.Behaviour {
	case SetupKeys:
		f.writeKeys(conn, f.Keys())
	case SetupRefuses:
		f.writeResult(conn, approver.ResultBody{Outcome: "refused", Refusal: f.refusal("not_configured"), RetryAfterSeconds: f.RetryAfter})
	case SetupHolds:
		if f.untilCancel(conn) {
			f.writeResult(conn, approver.ResultBody{Outcome: "refused", Refusal: f.refusal("not_configured")})
		}
	}
}

// serveApprove is the approval scripts: hello, the keys, the plan, then the answer.
func (f *Fake) serveApprove(conn net.Conn) {
	if !f.greet(conn) {
		return
	}
	if f.Behaviour == NotConfigured {
		f.writeResult(conn, approver.ResultBody{Outcome: "refused", Refusal: "not_configured"})
		return
	}
	if f.Behaviour == WrongKeys {
		f.writeKeys(conn, []approver.PinnedKey{pinned(approver.Passcode, f.other)})
		f.drain(conn)
		return
	}
	f.writeKeys(conn, f.Keys())
	frame, ok := f.next(conn)
	if !ok {
		return
	}
	body, err := approver.DecodeApprove(frame)
	if err != nil {
		f.t.Errorf("helpertest: the approve frame is not an approve body: %v", err)
		return
	}
	f.approve.Do(func() { close(f.approved) })
	facts := planFacts(body.Sealed)
	switch f.Behaviour {
	case RefusesApprove:
		f.writeResult(conn, approver.ResultBody{Outcome: "refused", Refusal: f.refusal("rate_limited"), RetryAfterSeconds: f.RetryAfter})
	case Denies:
		f.writeResult(conn, approver.ResultBody{Outcome: "denied"})
	case ClosesAfterApprove:
		return
	case Holds, IgnoresCancel:
		f.hold(conn)
	case ApprovedNotRun:
		f.writeResult(conn, f.signed("not_run", 0, facts, f.signer()))
	case BadSignature:
		f.writeResult(conn, f.signed("applied", 200, facts, f.other))
	default:
		f.approves(conn, facts)
	}
}

// hold waits for the cancel Holds answers, or for the end of the connection.
// IgnoresCancel reads and records it and answers nothing.
func (f *Fake) hold(conn net.Conn) {
	if f.Behaviour == IgnoresCancel {
		f.drain(conn)
		return
	}
	if f.untilCancel(conn) {
		f.writeResult(conn, approver.ResultBody{Outcome: "not_run"})
	}
}

// approves is the Approves script after the plan: wait Delay (a cancel ends it
// with not_run), run the write, sign and answer.
func (f *Fake) approves(conn net.Conn, facts PlanFacts) {
	if f.Delay > 0 {
		cancelled, alive := f.pause(conn, f.Delay)
		if cancelled {
			f.writeResult(conn, approver.ResultBody{Outcome: "not_run"})
		}
		if cancelled || !alive {
			return
		}
	}
	status, outcome := 200, "applied"
	if f.Write != nil {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		status, outcome = f.Write(ctx, facts)
	}
	f.writeResult(conn, f.signed(outcome, status, facts, f.signer()))
}

// signed is a result whose signature is key's over the message for the plan.
func (f *Fake) signed(outcome string, status int, facts PlanFacts, key *ecdsa.PrivateKey) approver.ResultBody {
	digest := sha256.Sum256(approver.Message(facts.ID, facts.Sealed, f.PasswordAsPresence))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		f.t.Errorf("helpertest: sign: %v", err)
	}
	class := f.class()
	return approver.ResultBody{
		KeyClass:           &class,
		Outcome:            outcome,
		PasswordAsPresence: f.PasswordAsPresence,
		Signature:          signature,
		Status:             status,
	}
}

// planFacts reads the plan ID, and the device and tags of its first step, out of
// sealed plan bytes. It reads leniently: a plan the fake cannot read in full has
// the fields it could read, and the signature still covers the bytes.
func planFacts(sealed []byte) PlanFacts {
	facts := PlanFacts{Sealed: sealed}
	var p struct {
		ID    string `json:"id"`
		Steps []struct {
			Args json.RawMessage `json:"args"`
		} `json:"steps"`
	}
	if json.Unmarshal(sealed, &p) != nil {
		return facts
	}
	facts.ID = p.ID
	if len(p.Steps) == 0 {
		return facts
	}
	var args struct {
		Device string   `json:"device"`
		Tags   []string `json:"tags"`
	}
	if json.Unmarshal(p.Steps[0].Args, &args) == nil {
		facts.Device, facts.Tags = args.Device, args.Tags
	}
	return facts
}
