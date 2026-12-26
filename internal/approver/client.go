// The Go side of the helper's session (rulings C4 to C6): the hello exchange, the
// key frame checked against the pin before any plan byte is written, one cancel
// frame, and bounded waits. The caller owns the connection: these functions never
// close it (a cancelled context is the one exception), and they leave no deadline
// on it.
package approver

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// Mode is the argument the helper is started with: the session it runs (C12).
type Mode string

// The two sessions Go starts.
const (
	ModeApprove Mode = "approve"
	ModeSetup   Mode = "setup"
)

// The waits a zero Timing field stands for: the hello exchange, the helper's own
// bound on a session (fifteen minutes) plus a minute, and the wait for a result
// after a cancel.
const (
	DefaultHello       = 10 * time.Second
	DefaultResultBound = 16 * time.Minute
	DefaultCancelWait  = 10 * time.Second
)

// Timing bounds each wait of a session. A zero field is its default, and tests
// inject short ones.
type Timing struct {
	Hello       time.Duration // the hello exchange and each write; zero is DefaultHello
	ResultBound time.Duration // the wait for the result after the plan; zero is DefaultResultBound
	CancelWait  time.Duration // the wait for the result after a cancel; zero is DefaultCancelWait
	MinEpoch    int           // the lowest peer epoch accepted; zero is SecurityEpoch
}

// Resolved returns t with every zero field replaced by its default.
func (t Timing) Resolved() Timing {
	if t.Hello <= 0 {
		t.Hello = DefaultHello
	}
	if t.ResultBound <= 0 {
		t.ResultBound = DefaultResultBound
	}
	if t.CancelWait <= 0 {
		t.CancelWait = DefaultCancelWait
	}
	if t.MinEpoch <= 0 {
		t.MinEpoch = SecurityEpoch
	}
	return t
}

// ErrCancelled is returned when the cancel channel closed before the plan (or the
// setup body) was sent: the helper was never asked, so nothing was started and
// nothing was written.
var ErrCancelled = errors.New("approver: the session was cancelled before anything was sent")

// Hello is what the helper's first frame was: its epoch, or an early result (busy,
// or a refusal before the session began).
type Hello struct {
	PeerEpoch int
	Early     *ResultBody // set when the first frame was a result
}

// peerGone reports a write error a peer that already answered and closed causes.
func peerGone(err error) bool {
	return errors.Is(err, syscall.EPIPE) || connReset(err) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed)
}

// clearDeadlines leaves the connection without a deadline for the caller.
func clearDeadlines(conn net.Conn) {
	_ = conn.SetDeadline(time.Time{})
}

// sendFrame writes one frame within the given time.
func sendFrame(conn net.Conn, f Frame, within time.Duration) error {
	_ = conn.SetWriteDeadline(time.Now().Add(within))
	return WriteFrame(conn, f)
}

// readFailure turns the two ways a helper goes quiet into an approval_denied with
// its own message: it closed (EOF, or a reset when Go wrote to it after it closed)
// or it did not answer in time. Any other
// failure, including a frame that ends inside its length, stays a wire error.
func readFailure(err error, closed, late string) error {
	switch {
	case errors.Is(err, io.EOF), connReset(err):
		return tkerr.Wrap(tkerr.ApprovalDenied, err, closed, helperCheckHint)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return tkerr.Wrap(tkerr.ApprovalDenied, err, late, helperCheckHint)
	}
	return err
}

// closedBefore names the frame a helper that closed was still owing.
func closedBefore(err error, owed string) error {
	if errors.Is(err, io.EOF) {
		return tkerr.Wrap(tkerr.Internal, err, "approver: the helper closed the connection before it sent "+owed,
			helperProtocolHint)
	}
	return err
}

// Handshake writes Go's hello and reads the helper's first frame (C4). It writes
// before it reads: a helper that is not busy reads Go's hello first, and one that
// is busy answers a result and closes without reading, so a write that fails as a
// closed peer's does (EPIPE, a reset, a closed pipe or connection) is excused and
// the read tells what happened. A hello below Timing.MinEpoch is approval_denied;
// a result is returned as Early; a close or silence is approval_denied; any other
// kind is a wire error. No deadline stays on the connection.
func Handshake(conn net.Conn, t Timing) (Hello, error) {
	t = t.Resolved()
	defer clearDeadlines(conn)
	hello, err := NewHello()
	if err != nil {
		return Hello{}, err
	}
	if err := sendFrame(conn, hello, t.Hello); err != nil && !peerGone(err) {
		return Hello{}, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(t.Hello))
	frame, err := ReadFrame(conn)
	if err != nil {
		return Hello{}, readFailure(err,
			"the helper closed the connection without answering hello",
			"the helper did not answer hello in time")
	}
	switch frame.Kind {
	case KindHello:
		body, err := DecodeHello(frame)
		if err != nil {
			return Hello{}, err
		}
		if body.Epoch < t.MinEpoch {
			return Hello{}, tkerr.New(tkerr.ApprovalDenied, "the helper is older than this tailkeeper", helperCheckHint)
		}
		return Hello{PeerEpoch: body.Epoch}, nil
	case KindResult:
		body, err := DecodeResult(frame)
		if err != nil {
			return Hello{}, err
		}
		return Hello{Early: &body}, nil
	}
	return Hello{}, wireError("the helper sent a " + string(frame.Kind) + " frame where hello was expected")
}

// oldHelperMessage and oldHelperHint are what a person reads when the helper sends no
// public keys, or says not_configured for a setup, because it is older than this
// tailkeeper or was set up before it: an S2b helper waits for the plan and never sends
// keys, and a helper set up before S3a holds none. The way out is the same in both
// cases, and it is not setup_writes alone, which an older helper refuses as already
// configured.
const (
	oldHelperMessage = "the Touch ID helper is older than this tailkeeper or was set up before it"
	oldHelperHint    = "update the helper app, then run Remove in its settings and setup_writes again"
)

// ReadKeys reads the frame the helper sends after its hello: its public keys, or a
// result (a helper that is not configured says so instead). The keys are checked
// by DecodePublicKeys; whether they are the pinned ones is CheckKeys' to say. A
// helper that stays silent for Timing.Hello is an older one (oldHelperMessage), a
// config_invalid error. No deadline stays on the connection.
func ReadKeys(conn net.Conn, t Timing) (keys []PinnedKey, early *ResultBody, err error) {
	t = t.Resolved()
	defer clearDeadlines(conn)
	_ = conn.SetReadDeadline(time.Now().Add(t.Hello))
	frame, err := ReadFrame(conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil, nil, tkerr.Wrap(tkerr.ConfigInvalid, err, oldHelperMessage, oldHelperHint)
	}
	if err != nil {
		return nil, nil, readFailure(err, "the helper closed the connection before it sent its public keys", "")
	}
	switch frame.Kind {
	case KindPublicKeys:
		keys, err := DecodePublicKeys(frame)
		return keys, nil, err
	case KindResult:
		body, err := DecodeResult(frame)
		if err != nil {
			return nil, nil, err
		}
		return nil, &body, nil
	}
	return nil, nil, wireError("the helper sent a " + string(frame.Kind) + " frame where its public keys were expected")
}

// ApproveRequest is one approval to ask the helper for: the sealed plan bytes, the
// tier's minimum assurance, whether the explainer modelled the change, and the key
// hash pinned at setup.
type ApproveRequest struct {
	Sealed            []byte
	MinAssurance      string
	ExplainerModelled bool
	PinnedKeyHash     string
}

// ApproveReport is what one approval session did. ApproveSent is true once the plan
// frame was written whole: from then on the helper may have written, so a caller
// must not treat the plan as untouched. CancelSent says Go asked the helper to
// stop. TimedOut says a bound ended the wait with no result, so the helper should
// be killed.
type ApproveReport struct {
	Keys                                         []PinnedKey
	Result                                       ResultBody
	HasResult, ApproveSent, CancelSent, TimedOut bool
}

// waited is how awaitFrame ended.
type waited struct {
	frame      Frame
	cancelSent bool
	timedOut   bool
}

// awaitFrame waits for one frame. A reader goroutine reads it, so the loop can also
// watch the cancel channel, the bound and the context; on return the reader has
// ended (a read deadline in the past stops it) and the deadline is cleared, so no
// goroutine and no deadline outlive the call. A closed cancel channel writes one
// cancel frame, here, on the one goroutine that writes after the plan, so nothing
// else writes at the same time; the wait then shortens to Timing.CancelWait. A
// cancel that cannot be written is not an error: the helper may have answered and
// gone, and the read says which. A bound that ends the wait is timedOut, with no
// error.
func awaitFrame(ctx context.Context, conn net.Conn, cancel <-chan struct{}, t Timing) (waited, error) {
	type read struct {
		frame Frame
		err   error
	}
	reads := make(chan read, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		frame, err := ReadFrame(conn)
		reads <- read{frame, err}
	}()
	defer func() {
		_ = conn.SetReadDeadline(time.Unix(1, 0))
		<-ended
		_ = conn.SetReadDeadline(time.Time{})
	}()
	deadline := time.Now().Add(t.ResultBound)
	timer := time.NewTimer(t.ResultBound)
	defer timer.Stop()
	var out waited
	for {
		select {
		case r := <-reads:
			out.frame = r.frame
			return out, r.err
		case <-cancel:
			cancel = nil
			frame, err := NewCancel()
			if err != nil {
				return out, err
			}
			if sendFrame(conn, frame, t.Hello) != nil {
				continue
			}
			out.cancelSent = true
			if limit := time.Now().Add(t.CancelWait); limit.Before(deadline) {
				deadline = limit
				timer.Reset(time.Until(deadline))
			}
		case <-timer.C:
			out.timedOut = true
			return out, nil
		case <-ctx.Done():
			_ = conn.Close()
			return out, ctx.Err()
		}
	}
}

// RunApprove runs one approval over conn (C4 to C6, R8). It shakes hands, reads the
// helper's keys, checks them against req.PinnedKeyHash before any plan byte is
// written, sends the approve frame and waits for the result. An early result (busy,
// not configured) ends the run with HasResult. A closed cancel channel before the
// plan is sent is ErrCancelled and sends nothing; after it, one cancel frame goes
// out and the wait goes on for at most Timing.CancelWait. ResultBound, or
// CancelWait after a cancel, ends the wait with TimedOut. A done context closes the
// connection and returns the context's error. The result is not verified here: the
// caller holds the plan ID and checks it with CheckResult over report.Keys.
func RunApprove(ctx context.Context, conn net.Conn, req ApproveRequest, cancel <-chan struct{}, t Timing) (rep ApproveReport, err error) {
	t = t.Resolved()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer clearDeadlines(conn)
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	hello, err := Handshake(conn, t)
	if err != nil {
		return rep, err
	}
	if hello.Early != nil {
		rep.Result, rep.HasResult = *hello.Early, true
		return rep, nil
	}
	keys, early, err := ReadKeys(conn, t)
	if err != nil {
		return rep, err
	}
	if early != nil {
		rep.Result, rep.HasResult = *early, true
		return rep, nil
	}
	rep.Keys = keys
	if err := CheckKeys(keys, req.PinnedKeyHash); err != nil {
		return rep, err
	}
	if cancelled(cancel) {
		return rep, ErrCancelled
	}
	frame, err := NewApprove(req.Sealed, req.MinAssurance, req.ExplainerModelled)
	if err != nil {
		return rep, err
	}
	if err := sendFrame(conn, frame, t.Hello); err != nil {
		return rep, err
	}
	rep.ApproveSent = true
	w, err := awaitFrame(ctx, conn, cancel, t)
	rep.CancelSent, rep.TimedOut = w.cancelSent, w.timedOut
	if err != nil {
		return rep, closedBefore(err, "a result")
	}
	if w.timedOut {
		return rep, nil
	}
	body, err := DecodeResult(w.frame)
	if err != nil {
		return rep, err
	}
	rep.Result, rep.HasResult = body, true
	return rep, nil
}

// cancelled reports whether the cancel channel is closed. A nil channel never is.
func cancelled(cancel <-chan struct{}) bool {
	select {
	case <-cancel:
		return true
	default:
		return false
	}
}

// SetupReport is what one setup session did: the keys the helper made, or the
// result it refused with. BodySent, CancelSent and TimedOut are ApproveReport's
// ApproveSent, CancelSent and TimedOut for the setup body.
type SetupReport struct {
	Keys                                      []PinnedKey
	Result                                    ResultBody
	HasResult, BodySent, CancelSent, TimedOut bool
}

// RunSetup runs one setup over conn: hello, the setup body, then the helper's
// public keys or a result. The body is checked against B6 first, so a body the
// helper would refuse is never sent, and a zero epoch is this binary's. Cancel,
// bounds and the context behave as in RunApprove. The keys are decoded by
// DecodePublicKeys; pinning them is the caller's.
func RunSetup(ctx context.Context, conn net.Conn, body SetupBody, cancel <-chan struct{}, t Timing) (rep SetupReport, err error) {
	t = t.Resolved()
	if body.Epoch == 0 {
		body.Epoch = SecurityEpoch
	}
	raw, err := MarshalSetup(body)
	if err != nil {
		return rep, err
	}
	frame, err := Decode(raw)
	if err != nil {
		return rep, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer clearDeadlines(conn)
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	hello, err := Handshake(conn, t)
	if err != nil {
		return rep, err
	}
	if hello.Early != nil {
		rep.Result, rep.HasResult = *hello.Early, true
		return rep, nil
	}
	if cancelled(cancel) {
		return rep, ErrCancelled
	}
	if err := sendFrame(conn, frame, t.Hello); err != nil {
		return rep, err
	}
	rep.BodySent = true
	w, err := awaitFrame(ctx, conn, cancel, t)
	rep.CancelSent, rep.TimedOut = w.cancelSent, w.timedOut
	if err != nil {
		return rep, closedBefore(err, "its public keys or a result")
	}
	if w.timedOut {
		return rep, nil
	}
	// The call comes first: rep is returned after take has filled it.
	err = rep.take(w.frame)
	return rep, err
}

// take reads the frame that ended a setup: the helper's public keys or a result.
func (r *SetupReport) take(frame Frame) error {
	switch frame.Kind {
	case KindPublicKeys:
		keys, err := DecodePublicKeys(frame)
		if err != nil {
			return err
		}
		r.Keys = keys
	case KindResult:
		result, err := DecodeResult(frame)
		if err != nil {
			return err
		}
		r.Result, r.HasResult = result, true
	default:
		return wireError("the helper sent a " + string(frame.Kind) + " frame where its public keys or a result were expected")
	}
	return nil
}
