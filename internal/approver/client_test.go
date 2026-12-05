package approver_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// clientBounded is the timing the tests use when they expect no wait to run out: a
// run that wrongly waits fails in two seconds, not in the sixteen minutes of the
// default.
var clientBounded = approver.Timing{Hello: 2 * time.Second, ResultBound: 2 * time.Second, CancelWait: 2 * time.Second}

// clientSetupTailnet is the made-up tailnet ID the setup tests send.
const clientSetupTailnet = "T1234CNTRL"

// oldHelperText is what a person reads when the helper is older than this tailkeeper or
// was set up before it: what is wrong, then the way out. The error carries the first
// part as its message and the second as its hint.
const oldHelperText = "the Touch ID helper is older than this tailkeeper or was set up before it; " +
	"update the helper app, then run Remove in its settings and setup_writes again"

// clientCtx is a context that ends after ten seconds, or with the test, so a run that
// waits on a helper gone quiet cannot outlast ten seconds.
func clientCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(stop)
	return ctx
}

// clientPair returns the two ends of one TCP loopback connection; both close when
// the test ends.
func clientPair(t *testing.T) (goEnd, helperEnd net.Conn) {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	dialled, err := new(net.Dialer).DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	peer, ok := <-accepted
	if !ok {
		t.Fatal("accept on loopback failed")
	}
	t.Cleanup(func() {
		_ = dialled.Close()
		_ = peer.Close()
	})
	return dialled, peer
}

// clientPeer is the scripted helper on one end of a loopback pair. It records
// every frame it reads, and its script runs on its own goroutine.
type clientPeer struct {
	t      *testing.T
	conn   net.Conn
	hello  approver.Frame
	mu     sync.Mutex
	frames []approver.Frame
	endErr error
	done   chan struct{}
}

// newClientPeer starts script as the helper on conn. The hello it answers with is
// built here, on the test's goroutine, at this binary's epoch.
func newClientPeer(t *testing.T, conn net.Conn, script func(p *clientPeer)) *clientPeer {
	t.Helper()
	p := &clientPeer{t: t, conn: conn, hello: clientHello(t, approver.SecurityEpoch), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		script(p)
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Errorf("the scripted helper did not finish")
		}
	})
	return p
}

// tryRead reads one frame within five seconds and records it.
func (p *clientPeer) tryRead() (approver.Frame, error) {
	_ = p.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := approver.ReadFrame(p.conn)
	if err != nil {
		return approver.Frame{}, err
	}
	p.mu.Lock()
	p.frames = append(p.frames, f)
	p.mu.Unlock()
	return f, nil
}

// read is tryRead that reports a failure to read as a test error.
func (p *clientPeer) read() (approver.Frame, bool) {
	f, err := p.tryRead()
	if err != nil {
		p.t.Errorf("the scripted helper could not read a frame: %v", err)
		return approver.Frame{}, false
	}
	return f, true
}

// write sends one frame, and reports a failure to write as a test error.
func (p *clientPeer) write(f approver.Frame) {
	_ = p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := approver.WriteFrame(p.conn, f); err != nil {
		p.t.Errorf("the scripted helper could not write a frame: %v", err)
	}
}

// greet reads Go's hello and answers with the helper's.
func (p *clientPeer) greet() bool {
	f, ok := p.read()
	if !ok {
		return false
	}
	if f.Kind != approver.KindHello {
		p.t.Errorf("the first frame Go sent is a %s, want hello", f.Kind)
		return false
	}
	p.write(p.hello)
	return true
}

// drain reads until the connection ends and keeps the error that ended it.
func (p *clientPeer) drain() {
	for {
		if _, err := p.tryRead(); err != nil {
			p.endErr = err
			return
		}
	}
}

// wait blocks until the script has finished.
func (p *clientPeer) wait() {
	p.t.Helper()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		p.t.Fatal("the scripted helper did not finish")
	}
}

// kinds returns the kind of every frame the script read, in order.
func (p *clientPeer) kinds() []approver.Kind {
	p.mu.Lock()
	defer p.mu.Unlock()
	kinds := make([]approver.Kind, len(p.frames))
	for i, f := range p.frames {
		kinds[i] = f.Kind
	}
	return kinds
}

// frame returns the i-th frame the script read.
func (p *clientPeer) frame(i int) approver.Frame {
	p.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= len(p.frames) {
		p.t.Fatalf("the scripted helper read %d frames, want at least %d", len(p.frames), i+1)
	}
	return p.frames[i]
}

func clientHello(t *testing.T, epoch int) approver.Frame {
	t.Helper()
	return bodyFrame(approver.KindHello, canonicalRaw(t, approver.HelloBody{Epoch: epoch}))
}

func clientKeys(t *testing.T, keys []approver.PinnedKey) approver.Frame {
	t.Helper()
	bodies := make([]approver.PublicKeyBody, len(keys))
	for i, key := range keys {
		bodies[i] = approver.PublicKeyBody(key)
	}
	return bodyFrame(approver.KindPublicKeys, canonicalRaw(t, bodies))
}

func clientResult(t *testing.T, body approver.ResultBody) approver.Frame {
	t.Helper()
	return bodyFrame(approver.KindResult, canonicalRaw(t, body))
}

func clientCancel(t *testing.T) approver.Frame {
	t.Helper()
	frame, err := approver.NewCancel()
	if err != nil {
		t.Fatalf("NewCancel = %v", err)
	}
	return frame
}

// clientBrokenWrites is a connection whose writes fail as a peer that already
// closed makes them fail; its reads pass through.
type clientBrokenWrites struct {
	net.Conn
	err error
}

func (c clientBrokenWrites) Write([]byte) (int, error) { return 0, c.err }

// clientRequest is an approve request over the shared test plan, pinned to keys.
func clientRequest(keys []approver.PinnedKey) approver.ApproveRequest {
	return approver.ApproveRequest{
		Sealed:            sealedPlan,
		MinAssurance:      "presence",
		ExplainerModelled: true,
		PinnedKeyHash:     approver.KeySetHash(keys),
	}
}

// clientRunResult is what RunApprove returned, handed over a channel.
type clientRunResult struct {
	report approver.ApproveReport
	err    error
}

// clientRunApprove runs RunApprove on its own goroutine.
func clientRunApprove(ctx context.Context, conn net.Conn, req approver.ApproveRequest, cancel <-chan struct{}, timing approver.Timing) <-chan clientRunResult {
	out := make(chan clientRunResult, 1)
	go func() {
		report, err := approver.RunApprove(ctx, conn, req, cancel, timing)
		out <- clientRunResult{report, err}
	}()
	return out
}

// clientAwait returns what a run returned, or fails the test after five seconds.
func clientAwait(t *testing.T, out <-chan clientRunResult) clientRunResult {
	t.Helper()
	select {
	case got := <-out:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("the run did not return")
		return clientRunResult{}
	}
}

// clientCancelOnSignal closes cancel once ready is closed, or when the test ends.
func clientCancelOnSignal(t *testing.T, ready <-chan struct{}, cancel chan struct{}) {
	t.Helper()
	go func() {
		select {
		case <-ready:
			close(cancel)
		case <-t.Context().Done():
		}
	}()
}

// C4: Go writes its hello first, then reads the helper's.
func TestHandshakeWritesHelloAndReadsHello(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	reply := clientHello(t, 3)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if _, ok := p.read(); ok {
			p.write(reply)
		}
	})
	got, err := approver.Handshake(goEnd, clientBounded)
	if err != nil {
		t.Fatalf("Handshake = %v, want the helper's hello", err)
	}
	if got.PeerEpoch != 3 || got.Early != nil {
		t.Fatalf("Handshake = %+v, want peer epoch 3 and no early result", got)
	}
	peer.wait()
	body, err := approver.DecodeHello(peer.frame(0))
	if err != nil || body.Epoch != approver.SecurityEpoch {
		t.Fatalf("the helper received %+v (%v), want Go's hello at epoch %d", body, err, approver.SecurityEpoch)
	}
}

// A helper that answered busy and closed never reads Go's hello, so the write may
// fail as a closed peer's does. Handshake reads the result anyway, and only those
// four write errors are excused.
func TestHandshakeToleratesAPeerThatClosedAfterBusy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"EPIPE", syscall.EPIPE},
		{"ECONNRESET", syscall.ECONNRESET},
		{"ErrClosedPipe", io.ErrClosedPipe},
		{"ErrClosed", net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			goEnd, helperEnd := clientPair(t)
			busy := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "busy"})
			newClientPeer(t, helperEnd, func(p *clientPeer) {
				p.write(busy)
				_ = p.conn.Close()
			})
			conn := clientBrokenWrites{Conn: goEnd, err: &net.OpError{Op: "write", Net: "tcp", Err: tc.cause}}
			got, err := approver.Handshake(conn, clientBounded)
			if err != nil {
				t.Fatalf("Handshake = %v, want the busy result", err)
			}
			if got.Early == nil || got.Early.Refusal != "busy" {
				t.Fatalf("Handshake = %+v, want an early busy refusal", got)
			}
		})
	}
}

// Any other write error is a real failure: the excuse is a closed list.
func TestHandshakeRefusesAnyOtherWriteError(t *testing.T) {
	goEnd, _ := clientPair(t)
	cause := errors.New("the disk is on fire")
	_, err := approver.Handshake(clientBrokenWrites{Conn: goEnd, err: cause}, clientBounded)
	_ = wantCode(t, err, tkerr.Internal)
	if !errors.Is(err, cause) {
		t.Fatalf("error = %v, want the write failure in its chain", err)
	}
}

// A helper that is busy, or refuses early, answers a result instead of hello.
func TestHandshakeReturnsAnEarlyResult(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	busy := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "busy", RetryAfterSeconds: 30})
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if _, ok := p.read(); ok {
			p.write(busy)
		}
	})
	got, err := approver.Handshake(goEnd, clientBounded)
	if err != nil {
		t.Fatalf("Handshake = %v, want the early result", err)
	}
	if got.Early == nil || got.Early.Outcome != "refused" || got.Early.Refusal != "busy" || got.Early.RetryAfterSeconds != 30 {
		t.Fatalf("Handshake = %+v, want a busy refusal with a 30 s delay", got)
	}
	if got.PeerEpoch != 0 {
		t.Fatalf("peer epoch = %d, want 0 when no hello arrived", got.PeerEpoch)
	}
}

// A helper below the minimum epoch is refused; one at the minimum is not.
func TestHandshakeRefusesAnOlderEpoch(t *testing.T) {
	for _, tc := range []struct {
		epoch int
		older bool
	}{{4, true}, {5, false}, {6, false}} {
		goEnd, helperEnd := clientPair(t)
		reply := clientHello(t, tc.epoch)
		newClientPeer(t, helperEnd, func(p *clientPeer) {
			if _, ok := p.read(); ok {
				p.write(reply)
			}
		})
		got, err := approver.Handshake(goEnd, approver.Timing{MinEpoch: 5})
		if !tc.older {
			if err != nil || got.PeerEpoch != tc.epoch {
				t.Errorf("epoch %d: Handshake = %+v, %v, want it accepted", tc.epoch, got, err)
			}
			continue
		}
		wantContains(t, err, tkerr.ApprovalDenied, "the helper is older than this tailkeeper")
	}
}

// A helper that never answers is refused when the hello window ends.
func TestHandshakeTimesOut(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	newClientPeer(t, helperEnd, (*clientPeer).drain)
	_, err := approver.Handshake(goEnd, approver.Timing{Hello: 50 * time.Millisecond})
	wantContains(t, err, tkerr.ApprovalDenied, "did not answer hello")
}

// A helper that closes without a word is refused with its own message.
func TestHandshakeEOFIsApprovalDenied(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		p.read()
		_ = p.conn.Close()
	})
	_, err := approver.Handshake(goEnd, clientBounded)
	wantContains(t, err, tkerr.ApprovalDenied, "closed the connection without answering hello")
}

// The first frame is hello or a result: anything else is a wire error.
func TestHandshakeRefusesAFrameThatIsNeitherHelloNorResult(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	stray := clientCancel(t)
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if _, ok := p.read(); ok {
			p.write(stray)
		}
	})
	_, err := approver.Handshake(goEnd, clientBounded)
	wantContains(t, err, tkerr.Internal, "where hello was expected")
}

// The connection is the caller's after Handshake: no deadline stays on it.
func TestHandshakeLeavesNoDeadlineOnTheConnection(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	release := make(chan struct{})
	reply, later := clientHello(t, approver.SecurityEpoch), clientCancel(t)
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if _, ok := p.read(); !ok {
			return
		}
		p.write(reply)
		select {
		case <-release:
			p.write(later)
		case <-time.After(5 * time.Second):
		}
	})
	if _, err := approver.Handshake(goEnd, approver.Timing{Hello: 30 * time.Millisecond}); err != nil {
		t.Fatalf("Handshake = %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	f, err := approver.ReadFrame(goEnd)
	if err != nil || f.Kind != approver.KindCancel {
		t.Fatalf("ReadFrame after Handshake = %+v, %v, want the later frame: a deadline was left on the connection", f, err)
	}
}

// ReadKeys takes the public_keys frame the helper sends after its hello.
func TestReadKeysAcceptsPublicKeys(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	want := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t)), pinned(t, approver.Biometric, newKey(t))}
	frame := clientKeys(t, want)
	newClientPeer(t, helperEnd, func(p *clientPeer) { p.write(frame) })
	keys, early, err := approver.ReadKeys(goEnd, clientBounded)
	if err != nil || early != nil {
		t.Fatalf("ReadKeys = %v, %v, want the keys", early, err)
	}
	if len(keys) != 2 || keys[0].Class != want[0].Class || !bytes.Equal(keys[0].X963, want[0].X963) ||
		keys[1].Class != want[1].Class || !bytes.Equal(keys[1].X963, want[1].X963) {
		t.Fatalf("ReadKeys = %+v, want %+v", keys, want)
	}
}

// A helper that is not configured answers a result in place of its keys.
func TestReadKeysReturnsAnEarlyRefusal(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	frame := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "not_configured"})
	newClientPeer(t, helperEnd, func(p *clientPeer) { p.write(frame) })
	keys, early, err := approver.ReadKeys(goEnd, clientBounded)
	if err != nil || keys != nil {
		t.Fatalf("ReadKeys = %v, %v, want no keys and no error", keys, err)
	}
	if early == nil || early.Refusal != "not_configured" {
		t.Fatalf("ReadKeys early = %+v, want a not_configured refusal", early)
	}
}

// Any frame but public_keys or a result is a wire error.
func TestReadKeysRefusesAnyOtherFrame(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	frame := clientHello(t, approver.SecurityEpoch)
	newClientPeer(t, helperEnd, func(p *clientPeer) { p.write(frame) })
	_, _, err := approver.ReadKeys(goEnd, clientBounded)
	wantContains(t, err, tkerr.Internal, "where its public keys were expected")
}

// A helper that closes before its keys, or sends none in time, is refused.
func TestReadKeysRefusesAHelperThatClosesOrIsSilent(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	newClientPeer(t, helperEnd, func(p *clientPeer) { _ = p.conn.Close() })
	_, _, err := approver.ReadKeys(goEnd, clientBounded)
	wantContains(t, err, tkerr.ApprovalDenied, "closed the connection before it sent its public keys")

	silentGo, silentHelper := clientPair(t)
	newClientPeer(t, silentHelper, (*clientPeer).drain)
	_, _, err = approver.ReadKeys(silentGo, approver.Timing{Hello: 50 * time.Millisecond})
	wantContains(t, err, tkerr.ConfigInvalid, "older than this tailkeeper")
}

// An S2b helper, or one set up before S3a, answers hello and then waits for the plan:
// it never sends its public keys. The run ends within the key wait, names the helper
// as older, and has sent no byte of the plan.
func TestHelperThatSendsNoKeysIsNamedAsOld(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if p.greet() {
			p.drain()
		}
	})
	timing := approver.Timing{Hello: 300 * time.Millisecond, ResultBound: 2 * time.Second, CancelWait: 2 * time.Second}
	started := time.Now()
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(nil), nil, timing)
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Errorf("the run took %v, want it to end within the key wait of %v", elapsed, timing.Hello)
	}
	e := wantCode(t, err, tkerr.ConfigInvalid)
	if got := e.Message + "; " + e.Hint; got != oldHelperText {
		t.Errorf("the error says %q, want %q", got, oldHelperText)
	}
	if report.ApproveSent || report.HasResult || report.Keys != nil {
		t.Errorf("report = %+v, want nothing sent and no result", report)
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello}) {
		t.Fatalf("the helper received %v, want only Go's hello", got)
	}
}

// An older helper answers a setup it could not finish with not_configured, so the
// refusal that comes back from setup carries the same way out as a helper that sent
// no keys: update, Remove, and setup_writes again, not setup_writes alone.
func TestOldHelperNotConfiguredHint(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	refusal := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "not_configured"})
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		if _, ok := p.read(); ok {
			p.write(refusal)
		}
	})
	body := approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: clientSetupTailnet}
	report, err := approver.RunSetup(clientCtx(t), goEnd, body, nil, clientBounded)
	if err != nil || !report.HasResult || report.Result.Refusal != "not_configured" {
		t.Fatalf("RunSetup = %+v, %v, want the not_configured refusal", report, err)
	}
	e := wantCode(t, approver.RefusalError(report.Result), tkerr.ConfigInvalid)
	_, wantHint, _ := strings.Cut(oldHelperText, "; ")
	if e.Hint != wantHint {
		t.Errorf("the hint is %q, want %q", e.Hint, wantHint)
	}
	if !strings.Contains(e.Message, "older build") {
		t.Errorf("the message %q does not say an older build may be the cause", e.Message)
	}
}

// R8: the approve frame follows the keys, and it carries this binary's epoch, the
// tier's minimum assurance, the explainer flag and the exact sealed bytes.
func TestRunApproveSendsTheApproveBodyAfterTheKeys(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	key := newKey(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, key)}
	class := approver.Passcode
	signature := sign(t, key, testPlanID, sealedPlan)
	keysFrame := clientKeys(t, keys)
	resultFrame := clientResult(t, approver.ResultBody{Outcome: "applied", KeyClass: &class, Signature: signature, Status: 200})
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		if _, ok := p.read(); ok {
			p.write(resultFrame)
		}
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), nil, clientBounded)
	if err != nil {
		t.Fatalf("RunApprove = %v, want the helper's result", err)
	}
	if !report.ApproveSent || !report.HasResult || report.CancelSent || report.TimedOut {
		t.Fatalf("report = %+v, want the approve sent, a result, no cancel and no timeout", report)
	}
	if report.Result.Outcome != "applied" || report.Result.Status != 200 || !bytes.Equal(report.Result.Signature, signature) {
		t.Fatalf("result = %+v, want the helper's applied result", report.Result)
	}
	if len(report.Keys) != 1 || !bytes.Equal(report.Keys[0].X963, keys[0].X963) {
		t.Fatalf("report keys = %+v, want the helper's key", report.Keys)
	}
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello, approver.KindApprove}) {
		t.Fatalf("the helper received %v, want hello and approve", got)
	}
	body, err := approver.DecodeApprove(peer.frame(1))
	if err != nil {
		t.Fatalf("DecodeApprove = %v", err)
	}
	if body.Epoch != approver.SecurityEpoch || body.MinAssurance != "presence" || !body.ExplainerModelled || !bytes.Equal(body.Sealed, sealedPlan) {
		t.Fatalf("approve body = %+v, want epoch %d, presence, modelled and the exact sealed bytes", body, approver.SecurityEpoch)
	}
}

// R8: keys that are not the pinned ones are refused before one plan byte is
// written, so the helper never sees an approve frame.
func TestRunApproveRefusesKeysThatAreNotPinned(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	offered := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	req := clientRequest([]approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))})
	keysFrame := clientKeys(t, offered)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if p.greet() {
			p.write(keysFrame)
			p.drain()
		}
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, req, nil, clientBounded)
	_ = wantCode(t, err, tkerr.ApprovalDenied)
	if report.ApproveSent || report.HasResult {
		t.Fatalf("report = %+v, want nothing sent after the keys were refused", report)
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello}) {
		t.Fatalf("the helper received %v, want only Go's hello", got)
	}
}

// No pin is a broken setup, and the plan is not sent.
func TestRunApproveRefusesAnEmptyPin(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	req := clientRequest(keys)
	req.PinnedKeyHash = ""
	keysFrame := clientKeys(t, keys)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if p.greet() {
			p.write(keysFrame)
			p.drain()
		}
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, req, nil, clientBounded)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
	if report.ApproveSent {
		t.Fatal("the approve frame was sent with no pinned key hash")
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello}) {
		t.Fatalf("the helper received %v, want only Go's hello", got)
	}
}

// A request the codec cannot build sends nothing after the keys.
func TestRunApproveRefusesAnApproveItCannotBuild(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	req := clientRequest(keys)
	req.MinAssurance = "root"
	keysFrame := clientKeys(t, keys)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if p.greet() {
			p.write(keysFrame)
			p.drain()
		}
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, req, nil, clientBounded)
	wantContains(t, err, tkerr.Internal, "min_assurance")
	if report.ApproveSent {
		t.Fatal("an approve frame the codec refused was sent")
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello}) {
		t.Fatalf("the helper received %v, want only Go's hello", got)
	}
}

// A helper that is busy answers before it reads anything; the run ends there.
func TestRunApproveReturnsAnEarlyBusyResult(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	busy := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "busy"})
	newClientPeer(t, helperEnd, func(p *clientPeer) { p.write(busy) })
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(nil), nil, clientBounded)
	if err != nil {
		t.Fatalf("RunApprove = %v, want the busy result", err)
	}
	if !report.HasResult || report.Result.Refusal != "busy" || report.ApproveSent || report.Keys != nil {
		t.Fatalf("report = %+v, want a busy result and nothing sent", report)
	}
}

// A helper that is not configured answers a result in place of its keys.
func TestRunApproveReturnsARefusalInPlaceOfTheKeys(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	refusal := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "not_configured"})
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if p.greet() {
			p.write(refusal)
		}
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(nil), nil, clientBounded)
	if err != nil {
		t.Fatalf("RunApprove = %v, want the refusal", err)
	}
	if !report.HasResult || report.Result.Refusal != "not_configured" || report.ApproveSent {
		t.Fatalf("report = %+v, want a not_configured refusal and nothing sent", report)
	}
}

// C6: a closed cancel channel writes one cancel frame and keeps waiting for the
// helper's not_run.
func TestRunApproveCancelSendsOneCancelAndWaitsForTheResult(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, keys)
	notRun := clientResult(t, approver.ResultBody{Outcome: "not_run"})
	gotApprove := make(chan struct{})
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		if _, ok := p.read(); !ok {
			return
		}
		close(gotApprove)
		f, ok := p.read()
		if !ok {
			return
		}
		if f.Kind != approver.KindCancel {
			p.t.Errorf("the frame after approve is a %s, want cancel", f.Kind)
		}
		p.write(notRun)
		p.drain()
	})
	cancel := make(chan struct{})
	clientCancelOnSignal(t, gotApprove, cancel)
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), cancel, clientBounded)
	if err != nil {
		t.Fatalf("RunApprove = %v, want the not_run result", err)
	}
	if !report.ApproveSent || !report.CancelSent || !report.HasResult || report.TimedOut || report.Result.Outcome != "not_run" {
		t.Fatalf("report = %+v, want approve and cancel sent and a not_run result", report)
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello, approver.KindApprove, approver.KindCancel}) {
		t.Fatalf("the helper received %v, want hello, approve and exactly one cancel", got)
	}
}

// A cancel that the helper never answers ends at CancelWait with TimedOut, so the
// caller can kill the helper.
func TestRunApproveCancelWithNoAnswerTimesOut(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, keys)
	gotApprove := make(chan struct{})
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		if _, ok := p.read(); !ok {
			return
		}
		close(gotApprove)
		p.drain()
	})
	cancel := make(chan struct{})
	clientCancelOnSignal(t, gotApprove, cancel)
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), cancel, approver.Timing{CancelWait: 80 * time.Millisecond})
	if err != nil {
		t.Fatalf("RunApprove = %v, want a timed-out report", err)
	}
	if !report.TimedOut || !report.CancelSent || !report.ApproveSent || report.HasResult {
		t.Fatalf("report = %+v, want the cancel sent and the wait timed out with no result", report)
	}
}

// The helper's own bound ends a run that nobody cancels: TimedOut with no cancel.
func TestRunApproveResultBoundTimesOut(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, keys)
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		p.drain()
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), nil, approver.Timing{ResultBound: 80 * time.Millisecond})
	if err != nil {
		t.Fatalf("RunApprove = %v, want a timed-out report", err)
	}
	if !report.TimedOut || report.CancelSent || !report.ApproveSent || report.HasResult {
		t.Fatalf("report = %+v, want the wait timed out with no cancel and no result", report)
	}
}

// A helper that dies after it read the plan leaves ApproveSent true: the write may
// have happened, so the caller must not treat the plan as untouched.
func TestRunApproveEOFAfterTheApproveFrameKeepsApproveSent(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, keys)
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		p.read()
		_ = p.conn.Close()
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), nil, clientBounded)
	wantContains(t, err, tkerr.Internal, "closed the connection before it sent a result")
	if !report.ApproveSent || report.HasResult || report.TimedOut {
		t.Fatalf("report = %+v, want the approve sent and no result", report)
	}
}

// Anything but a result after the approve frame is a wire error.
func TestRunApproveRefusesAFrameThatIsNotAResult(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame, stray := clientKeys(t, keys), clientHello(t, approver.SecurityEpoch)
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		if _, ok := p.read(); ok {
			p.write(stray)
		}
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), nil, clientBounded)
	wantContains(t, err, tkerr.Internal, "a result body was expected")
	if !report.ApproveSent || report.HasResult {
		t.Fatalf("report = %+v, want the approve sent and no result", report)
	}
}

// A cancel that arrived before the plan was sent sends no plan and no cancel: the
// helper is never asked, and the caller can tell.
func TestRunApproveCancelBeforeTheApproveSendsNothing(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, keys)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if p.greet() {
			p.write(keysFrame)
			p.drain()
		}
	})
	cancel := make(chan struct{})
	close(cancel)
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), cancel, clientBounded)
	if !errors.Is(err, approver.ErrCancelled) {
		t.Fatalf("RunApprove error = %v, want ErrCancelled", err)
	}
	if report.ApproveSent || report.CancelSent || report.HasResult {
		t.Fatalf("report = %+v, want nothing sent", report)
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello}) {
		t.Fatalf("the helper received %v, want only Go's hello", got)
	}
}

// C6: a cancelled context closes the connection and returns the context's error;
// the reader goroutine ends with it.
func TestRunApproveContextCancelClosesTheConnection(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, keys)
	gotApprove := make(chan struct{})
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		if _, ok := p.read(); !ok {
			return
		}
		close(gotApprove)
		p.drain()
	})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	out := clientRunApprove(ctx, goEnd, clientRequest(keys), nil, clientBounded)
	select {
	case <-gotApprove:
	case <-time.After(5 * time.Second):
		t.Fatal("the helper never received the approve frame")
	}
	stop()
	got := clientAwait(t, out)
	if !errors.Is(got.err, context.Canceled) {
		t.Fatalf("RunApprove error = %v, want context.Canceled", got.err)
	}
	if !got.report.ApproveSent {
		t.Fatalf("report = %+v, want ApproveSent kept", got.report)
	}
	peer.wait()
	if peer.endErr == nil || errors.Is(peer.endErr, os.ErrDeadlineExceeded) {
		t.Fatalf("the helper's read ended with %v, want the closed connection", peer.endErr)
	}
}

// The connection is the caller's after RunApprove: the deadline that stops the
// reader is cleared, so a later frame still reads.
func TestRunApproveLeavesNoDeadlineOnTheConnection(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	keys := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, keys)
	resultFrame := clientResult(t, approver.ResultBody{Outcome: "denied"})
	later := clientCancel(t)
	release := make(chan struct{})
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		p.write(keysFrame)
		if _, ok := p.read(); !ok {
			return
		}
		p.write(resultFrame)
		select {
		case <-release:
			p.write(later)
		case <-time.After(5 * time.Second):
		}
	})
	report, err := approver.RunApprove(clientCtx(t), goEnd, clientRequest(keys), nil, clientBounded)
	if err != nil || report.Result.Outcome != "denied" {
		t.Fatalf("RunApprove = %+v, %v, want the denied result", report, err)
	}
	close(release)
	f, err := approver.ReadFrame(goEnd)
	if err != nil || f.Kind != approver.KindCancel {
		t.Fatalf("ReadFrame after RunApprove = %+v, %v, want the later frame: a deadline was left on the connection", f, err)
	}
}

// RunSetup sends the setup body after hello and returns the keys the helper made.
func TestRunSetupReturnsKeys(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	want := []approver.PinnedKey{pinned(t, approver.Passcode, newKey(t))}
	keysFrame := clientKeys(t, want)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		if _, ok := p.read(); ok {
			p.write(keysFrame)
		}
	})
	body := approver.SetupBody{Tags: []string{"tag:ci", "tag:web"}, TailnetID: clientSetupTailnet}
	report, err := approver.RunSetup(clientCtx(t), goEnd, body, nil, clientBounded)
	if err != nil {
		t.Fatalf("RunSetup = %v, want the keys", err)
	}
	if !report.BodySent || report.HasResult || report.CancelSent || report.TimedOut || len(report.Keys) != 1 ||
		!bytes.Equal(report.Keys[0].X963, want[0].X963) {
		t.Fatalf("report = %+v, want the body sent and the helper's key", report)
	}
	peer.wait()
	sent, err := approver.DecodeSetup(peer.frame(1))
	if err != nil {
		t.Fatalf("DecodeSetup = %v", err)
	}
	if sent.Epoch != approver.SecurityEpoch || !slices.Equal(sent.Tags, body.Tags) || sent.TailnetID != clientSetupTailnet {
		t.Fatalf("the helper received %+v, want this binary's epoch, the tags and the tailnet", sent)
	}
}

// A refused setup is a result frame, not keys.
func TestRunSetupReturnsARefusedResult(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	refusal := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "not_configured"})
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		if _, ok := p.read(); ok {
			p.write(refusal)
		}
	})
	body := approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: clientSetupTailnet}
	report, err := approver.RunSetup(clientCtx(t), goEnd, body, nil, clientBounded)
	if err != nil {
		t.Fatalf("RunSetup = %v, want the refusal", err)
	}
	if !report.BodySent || !report.HasResult || report.Result.Refusal != "not_configured" || report.Keys != nil {
		t.Fatalf("report = %+v, want a not_configured result and no keys", report)
	}
}

// A cancel after the setup body is one cancel frame; the helper answers with its
// refusal and the run returns it.
func TestRunSetupCancel(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	refusal := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "not_configured"})
	gotBody := make(chan struct{})
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		if _, ok := p.read(); !ok {
			return
		}
		close(gotBody)
		f, ok := p.read()
		if !ok {
			return
		}
		if f.Kind != approver.KindCancel {
			p.t.Errorf("the frame after setup is a %s, want cancel", f.Kind)
		}
		p.write(refusal)
		p.drain()
	})
	cancel := make(chan struct{})
	clientCancelOnSignal(t, gotBody, cancel)
	body := approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: clientSetupTailnet}
	report, err := approver.RunSetup(clientCtx(t), goEnd, body, cancel, clientBounded)
	if err != nil {
		t.Fatalf("RunSetup = %v, want the refusal", err)
	}
	if !report.BodySent || !report.CancelSent || !report.HasResult || report.Result.Refusal != "not_configured" {
		t.Fatalf("report = %+v, want the cancel sent and the helper's refusal", report)
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello, approver.KindSetup, approver.KindCancel}) {
		t.Fatalf("the helper received %v, want hello, setup and one cancel", got)
	}
}

// A setup body the codec refuses is never sent, and a helper that answers busy is
// not sent one either.
func TestRunSetupSendsNothingItShouldNot(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	peer := newClientPeer(t, helperEnd, (*clientPeer).drain)
	bad := approver.SetupBody{Tags: []string{"ci"}, TailnetID: clientSetupTailnet}
	report, err := approver.RunSetup(clientCtx(t), goEnd, bad, nil, clientBounded)
	wantContains(t, err, tkerr.Internal, "tag")
	if report.BodySent {
		t.Fatal("a setup body the codec refused was sent")
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); len(got) != 0 {
		t.Fatalf("the helper received %v, want nothing", got)
	}

	busyGo, busyHelper := clientPair(t)
	busy := clientResult(t, approver.ResultBody{Outcome: "refused", Refusal: "busy"})
	newClientPeer(t, busyHelper, func(p *clientPeer) { p.write(busy) })
	good := approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: clientSetupTailnet}
	report, err = approver.RunSetup(clientCtx(t), busyGo, good, nil, clientBounded)
	if err != nil || !report.HasResult || report.Result.Refusal != "busy" || report.BodySent {
		t.Fatalf("RunSetup = %+v, %v, want the busy result and no body", report, err)
	}
}

// A cancel that arrived before the setup body was sent sends nothing.
func TestRunSetupCancelBeforeTheBodySendsNothing(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	peer := newClientPeer(t, helperEnd, func(p *clientPeer) {
		if p.greet() {
			p.drain()
		}
	})
	cancel := make(chan struct{})
	close(cancel)
	body := approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: clientSetupTailnet}
	report, err := approver.RunSetup(clientCtx(t), goEnd, body, cancel, clientBounded)
	if !errors.Is(err, approver.ErrCancelled) || report.BodySent || report.CancelSent {
		t.Fatalf("RunSetup = %+v, %v, want ErrCancelled and nothing sent", report, err)
	}
	_ = goEnd.Close()
	peer.wait()
	if got := peer.kinds(); !slices.Equal(got, []approver.Kind{approver.KindHello}) {
		t.Fatalf("the helper received %v, want only Go's hello", got)
	}
}

// After the setup body only keys or a result may come back.
func TestRunSetupRefusesAFrameThatIsNeitherKeysNorAResult(t *testing.T) {
	goEnd, helperEnd := clientPair(t)
	stray := clientHello(t, approver.SecurityEpoch)
	newClientPeer(t, helperEnd, func(p *clientPeer) {
		if !p.greet() {
			return
		}
		if _, ok := p.read(); ok {
			p.write(stray)
		}
	})
	body := approver.SetupBody{Tags: []string{"tag:ci"}, TailnetID: clientSetupTailnet}
	report, err := approver.RunSetup(clientCtx(t), goEnd, body, nil, clientBounded)
	wantContains(t, err, tkerr.Internal, "where its public keys or a result were expected")
	if !report.BodySent {
		t.Fatalf("report = %+v, want BodySent kept", report)
	}
}
