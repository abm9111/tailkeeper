package approval

import (
	"context"
	"sync"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
)

// core is one helper session and what it came to. It starts when the service makes it
// and ends when its Finalize has run; between the two, a call may wait for it, detach
// from it and come back, or cancel it. T is what Finalize returns: the plan for an
// approval, the setup outcome for a setup. The service holds the core; every call
// holds a Session on it.
type core[T any] struct {
	svc        *Service
	cancel     chan struct{}
	cancelOnce sync.Once
	done       chan struct{}

	mu       sync.Mutex
	result   T
	err      error
	finished time.Time
	proc     *approver.Process
}

// newCore makes a session that has not started.
func newCore[T any](svc *Service) *core[T] {
	return &core[T]{svc: svc, cancel: make(chan struct{}), done: make(chan struct{})}
}

// Session is one call's handle on a helper session. The service gives the call whose
// request created the session the owning handle, and every other call, whether it asked
// for the same session again or looked it up, a joining one. Whether a call may close
// the window is decided there, when the session is created, and not by which call
// reaches Wait first.
type Session[T any] struct {
	*core[T]
	owner bool
}

// handle returns a call's handle on the session: the owning one for the call that made
// it.
func (x *core[T]) handle(owner bool) *Session[T] {
	return &Session[T]{core: x, owner: owner}
}

// Done is closed when the session has ended and its Finalize has returned.
func (x *core[T]) Done() <-chan struct{} { return x.done }

// Running reports whether the session has not ended yet.
func (x *core[T]) Running() bool {
	select {
	case <-x.done:
		return false
	default:
		return true
	}
}

// Cancel asks the helper to stop: the session sends one cancel frame and waits for
// the helper's answer. It is safe to call from any goroutine, any number of times,
// and after the session ended. It is an explicit request to close the window, which
// the service makes when it closes; a call that only waits uses Wait, whose context
// closes the window only for the owning handle.
func (x *core[T]) Cancel() {
	x.cancelOnce.Do(func() { close(x.cancel) })
}

// outcome is what Finalize returned. It is called only after done is closed.
func (x *core[T]) outcome() (T, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.result, x.err
}

// finish records what Finalize returned and ends the session.
func (x *core[T]) finish(result T, err error) {
	x.mu.Lock()
	x.result, x.err, x.finished = result, err, x.svc.o.Now()
	x.mu.Unlock()
	close(x.done)
}

// endedAt is when the session ended; the zero time while it runs.
func (x *core[T]) endedAt() time.Time {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.finished
}

// setProc remembers the helper process, so Close can kill it.
func (x *core[T]) setProc(p *approver.Process) {
	x.mu.Lock()
	x.proc = p
	x.mu.Unlock()
}

// kill stops the helper process, if one was started.
func (x *core[T]) kill() {
	x.mu.Lock()
	p := x.proc
	x.mu.Unlock()
	if p != nil {
		p.Kill()
	}
}

// Wait waits for the session to end and returns what Finalize returned. With
// pendingAfter zero it waits for as long as it takes. With pendingAfter set, a session
// still running when that time has passed makes Wait return ErrPending, and the session
// goes on: a later Wait, or a lookup, finds its outcome. Any number of goroutines may
// wait.
//
// The window belongs to the call that started the session, and that call holds the
// owning handle. When its ctx ends first, Wait cancels the session and returns what
// Finalize returns once the helper has answered; a helper that has not answered within
// Timing.CancelWait leaves the session running and Wait returns ctx's error. When the ctx
// of a joining handle ends first, Wait stops waiting and returns ErrPending: it cancels
// nothing, because it did not open the window and the person may be reading it, and it
// does not matter whether it reached Wait before the starter did.
func (x *Session[T]) Wait(ctx context.Context, pendingAfter time.Duration) (T, error) {
	var zero T
	select {
	case <-x.done:
		return x.outcome()
	default:
	}
	var pending <-chan time.Time
	if pendingAfter > 0 {
		pending = x.svc.o.After(pendingAfter)
	}
	select {
	case <-x.done:
		return x.outcome()
	case <-pending:
		return zero, ErrPending
	case <-ctx.Done():
	}
	if !x.owner {
		return zero, ErrPending
	}
	x.Cancel()
	select {
	case <-x.done:
		return x.outcome()
	case <-x.svc.o.After(x.svc.timing.CancelWait):
		return zero, ctx.Err()
	}
}
