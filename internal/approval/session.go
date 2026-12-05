package approval

import (
	"context"
	"sync"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
)

// Session is one helper session and what it came to. It starts when the service
// makes it and ends when its Finalize has run; between the two, a caller may wait
// for it, detach from it and come back, or cancel it. T is what Finalize returns:
// the plan for an approval, the setup outcome for a setup.
type Session[T any] struct {
	svc        *Service
	cancel     chan struct{}
	cancelOnce sync.Once
	done       chan struct{}

	mu       sync.Mutex
	result   T
	err      error
	finished time.Time
	proc     *approver.Process
	waited   bool
}

// newSession makes a session that has not started.
func newSession[T any](svc *Service) *Session[T] {
	return &Session[T]{svc: svc, cancel: make(chan struct{}), done: make(chan struct{})}
}

// Done is closed when the session has ended and its Finalize has returned.
func (x *Session[T]) Done() <-chan struct{} { return x.done }

// Running reports whether the session has not ended yet.
func (x *Session[T]) Running() bool {
	select {
	case <-x.done:
		return false
	default:
		return true
	}
}

// Cancel asks the helper to stop: the session sends one cancel frame and waits for
// the helper's answer. It is safe to call from any goroutine, any number of times,
// and after the session ended.
func (x *Session[T]) Cancel() {
	x.cancelOnce.Do(func() { close(x.cancel) })
}

// outcome is what Finalize returned. It is called only after done is closed.
func (x *Session[T]) outcome() (T, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.result, x.err
}

// finish records what Finalize returned and ends the session.
func (x *Session[T]) finish(result T, err error) {
	x.mu.Lock()
	x.result, x.err, x.finished = result, err, x.svc.o.Now()
	x.mu.Unlock()
	close(x.done)
}

// endedAt is when the session ended; the zero time while it runs.
func (x *Session[T]) endedAt() time.Time {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.finished
}

// setProc remembers the helper process, so Close can kill it.
func (x *Session[T]) setProc(p *approver.Process) {
	x.mu.Lock()
	x.proc = p
	x.mu.Unlock()
}

// kill stops the helper process, if one was started.
func (x *Session[T]) kill() {
	x.mu.Lock()
	p := x.proc
	x.mu.Unlock()
	if p != nil {
		p.Kill()
	}
}

// startedByCaller reports whether the caller of this Wait is the call that started the
// session. The call that starts a session asks the service for it and then waits, so the
// first Wait a session gets is the starter's; every later Wait, from a plan_apply that
// joined the open window or from a lookup, belongs to a call that did not start it.
func (x *Session[T]) startedByCaller() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	first := !x.waited
	x.waited = true
	return first
}

// Wait waits for the session to end and returns what Finalize returned. With
// pendingAfter zero it waits for as long as it takes. With pendingAfter set, a session
// still running when that time has passed makes Wait return ErrPending, and the session
// goes on: a later Wait, or a lookup, finds its outcome. Any number of goroutines may
// wait.
//
// The window belongs to the call that started the session. When that call's ctx ends
// first, Wait cancels the session and returns what Finalize returns once the helper has
// answered; a helper that has not answered within Timing.CancelWait leaves the session
// running and Wait returns ctx's error. When the ctx of a call that joined the session
// ends first, Wait stops waiting and returns ErrPending: it cancels nothing, because it
// did not open the window and the owner may be reading it.
func (x *Session[T]) Wait(ctx context.Context, pendingAfter time.Duration) (T, error) {
	var zero T
	starter := x.startedByCaller()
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
	if !starter {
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
