// Package approval runs the helper's sessions for the app (rulings C5 and C6,
// decision D12): one in-process service owns every session, so a plan is never
// asked about twice at once, a call that waits too long can detach and come back,
// a cancelled call closes the helper's popup, and the last failure of a plan is
// remembered long enough for plan_status to show it. The session runs on its own
// goroutine under the service's context, never the caller's, so a caller that
// leaves does not end it.
package approval

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// ErrPending is what Wait returns when the session is still running after the time
// the caller was willing to wait. It is not a failure: the session goes on.
var ErrPending = errors.New("the approval is still pending")

// The waits the callers use: an MCP approval answers pending after 30 seconds, a
// setup after 3 (C5, D6). The CLI waits as long as it takes.
const (
	DefaultPending = 30 * time.Second
	SetupPending   = 3 * time.Second
)

// defaultRetention is how long a finished session is remembered, so plan_status
// can report what happened and the last failure.
const defaultRetention = time.Hour

// reapBound is how long a session waits for the helper to exit after the
// connection closed, before it kills it.
const reapBound = 2 * time.Second

// Options configure a Service.
type Options struct {
	// NewLauncher makes the launcher for a helper path and Team ID; nil means
	// approver.NewExecLauncher. Tests give the fake helper's factory.
	NewLauncher approver.LauncherFactory
	// Timing bounds the waits of every session.
	Timing approver.Timing
	// Retention is how long a finished session is remembered; zero is one hour.
	Retention time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// After makes a channel that fires after a duration; nil is time.After. Tests
	// inject it to fire the pending and cancel waits by hand.
	After func(time.Duration) <-chan time.Time
}

// Service owns the helper sessions of one process.
type Service struct {
	o      Options
	timing approver.Timing
	root   context.Context
	stop   context.CancelFunc
	live   sync.WaitGroup

	mu        sync.Mutex
	closed    bool
	approvals map[string]*core[plan.Plan]
	setups    map[string]*core[SetupOutcome]
}

// New makes a service. Its root context ends when Close is called.
func New(o Options) *Service {
	if o.NewLauncher == nil {
		o.NewLauncher = approver.NewExecLauncher
	}
	if o.Retention <= 0 {
		o.Retention = defaultRetention
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.After == nil {
		o.After = time.After
	}
	root, stop := context.WithCancel(context.Background())
	return &Service{
		o:         o,
		timing:    o.Timing.Resolved(),
		root:      root,
		stop:      stop,
		approvals: map[string]*core[plan.Plan]{},
		setups:    map[string]*core[SetupOutcome]{},
	}
}

// ApproveRequest is one approval to ask the helper for. Key names the plan: a
// second request with the key of a session still running joins that session.
type ApproveRequest struct {
	Key, HelperPath, TeamID, PinnedKeyHash string
	Sealed                                 []byte
	MinAssurance                           string
	ExplainerModelled                      bool
}

// Finalize turns what the session did into the plan's outcome. It runs once, on the
// session's goroutine, whether or not anyone is waiting; rep is the empty report
// when the helper could not be started, and runErr says why a session failed.
type Finalize func(rep approver.ApproveReport, runErr error) (plan.Plan, error)

// SetupRequest is one setup to run in the helper.
type SetupRequest struct {
	Key, HelperPath, TeamID string
	Body                    approver.SetupBody
}

// SetupOutcome is what a finished setup holds: the keys the helper made, their pin,
// and the tags it was set up for.
type SetupOutcome struct {
	Keys       []approver.PinnedKey
	KeySetHash string
	Tags       []string
}

// SetupFinalize is Finalize for a setup.
type SetupFinalize func(rep approver.SetupReport, runErr error) (SetupOutcome, error)

// closedError is what every call after Close returns.
func closedError() error {
	return tkerr.New(tkerr.Internal, "the approval service is closed", "restart the MCP server")
}

// Approve starts an approval session for req.Key, or joins the one still running:
// then fin is not called, the first caller's is. A session that has ended is
// replaced by a new one. The call that starts a session is given its owning handle and
// a call that joins one a joining handle, so only the starter's context closes the
// window (Session.Wait).
func (s *Service) Approve(req ApproveRequest, fin Finalize) (*Session[plan.Plan], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, closedError()
	}
	s.pruneLocked()
	if x, ok := s.approvals[req.Key]; ok && x.Running() {
		return x.handle(false), nil
	}
	if fin == nil {
		fin = func(_ approver.ApproveReport, err error) (plan.Plan, error) { return plan.Plan{}, err }
	}
	x := newCore[plan.Plan](s)
	s.approvals[req.Key] = x
	s.live.Add(1)
	go func() {
		defer s.live.Done()
		var rep approver.ApproveReport
		runErr := s.withHelper(x, approver.ModeApprove, req.HelperPath, req.TeamID, func(conn net.Conn) (bool, error) {
			areq := approver.ApproveRequest{
				Sealed:            req.Sealed,
				MinAssurance:      req.MinAssurance,
				ExplainerModelled: req.ExplainerModelled,
				PinnedKeyHash:     req.PinnedKeyHash,
			}
			var err error
			rep, err = approver.RunApprove(s.root, conn, areq, x.cancel, s.timing)
			return rep.TimedOut, err
		})
		result, err := fin(rep, runErr)
		x.finish(result, err)
	}()
	return x.handle(true), nil
}

// Setup starts a setup session for req.Key, or joins the one still running, and gives
// the call the owning or the joining handle as Approve does.
func (s *Service) Setup(req SetupRequest, fin SetupFinalize) (*Session[SetupOutcome], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, closedError()
	}
	s.pruneLocked()
	if x, ok := s.setups[req.Key]; ok && x.Running() {
		return x.handle(false), nil
	}
	if fin == nil {
		fin = func(_ approver.SetupReport, err error) (SetupOutcome, error) { return SetupOutcome{}, err }
	}
	x := newCore[SetupOutcome](s)
	s.setups[req.Key] = x
	s.live.Add(1)
	go func() {
		defer s.live.Done()
		var rep approver.SetupReport
		runErr := s.withHelper(x, approver.ModeSetup, req.HelperPath, req.TeamID, func(conn net.Conn) (bool, error) {
			var err error
			rep, err = approver.RunSetup(s.root, conn, req.Body, x.cancel, s.timing)
			return rep.TimedOut, err
		})
		result, err := fin(rep, runErr)
		x.finish(result, err)
	}()
	return x.handle(true), nil
}

// withHelper starts the helper, runs one session over its connection and reaps it.
// run returns whether the wait timed out (the helper must then be killed) and the
// run's error. A helper that exits with one of its launch codes names the reason in
// the error, unless Go ended the session itself (a cancel before the plan was sent,
// the service's context ending): the helper's exit is then the effect, not the cause.
func (s *Service) withHelper(x sessionHandle, mode approver.Mode, helperPath, teamID string, run func(conn net.Conn) (timedOut bool, err error)) error {
	proc, err := s.o.NewLauncher(helperPath, teamID).Start(s.root, mode)
	if err != nil {
		return err
	}
	x.setProc(proc)
	timedOut, runErr := run(proc.Conn)
	code := s.reap(proc, timedOut)
	if runErr == nil {
		return nil
	}
	if errors.Is(runErr, approver.ErrCancelled) || errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
		// Go ended the session itself, and the helper's exit code is what that did to it.
		return runErr
	}
	if reason := approver.ExitReason(code); reason != "" {
		e := tkerr.From(runErr)
		return tkerr.Wrap(e.Code, runErr, e.Message+" ("+reason+")", e.Hint)
	}
	return runErr
}

// sessionHandle is what withHelper needs of a session, whatever it returns.
type sessionHandle interface {
	setProc(p *approver.Process)
}

// reap closes the connection, kills the helper when the wait timed out, waits for
// it to exit for at most reapBound, kills it if it has not, and returns its exit
// code (-1 when a signal ended it).
func (s *Service) reap(proc *approver.Process, kill bool) int {
	_ = proc.Conn.Close()
	if kill {
		proc.Kill()
	}
	type exit struct {
		code int
		err  error
	}
	waited := make(chan exit, 1)
	go func() {
		code, err := proc.Wait()
		waited <- exit{code, err}
	}()
	var e exit
	select {
	case e = <-waited:
	case <-s.o.After(reapBound):
		proc.Kill()
		e = <-waited
	}
	return e.code
}

// pruneLocked forgets the sessions that ended longer ago than the retention. The
// caller holds s.mu.
func (s *Service) pruneLocked() {
	now := s.o.Now()
	for key, x := range s.approvals {
		if end := x.endedAt(); !end.IsZero() && now.Sub(end) > s.o.Retention {
			delete(s.approvals, key)
		}
	}
	for key, x := range s.setups {
		if end := x.endedAt(); !end.IsZero() && now.Sub(end) > s.o.Retention {
			delete(s.setups, key)
		}
	}
}

// LookupApprove returns a joining handle on the approval session for key: the one
// running, or the last to end within the retention. A lookup never starts a session,
// so it never returns the owning handle.
func (s *Service) LookupApprove(key string) (*Session[plan.Plan], bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	x, ok := s.approvals[key]
	if !ok {
		return nil, false
	}
	return x.handle(false), true
}

// LookupSetup returns a joining handle on the setup session for key, as LookupApprove
// does.
func (s *Service) LookupSetup(key string) (*Session[SetupOutcome], bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	x, ok := s.setups[key]
	if !ok {
		return nil, false
	}
	return x.handle(false), true
}

// Attempt is a failed approval: when it ended, the error's code, and its message
// with every invisible character shown as an escape.
type Attempt struct {
	At            time.Time
	Code, Message string
}

// LastAttempt returns the last approval of key that ended in an error, while it is
// within the retention and no newer session has replaced it.
func (s *Service) LastAttempt(key string) (Attempt, bool) {
	x, ok := s.LookupApprove(key)
	if !ok || x.Running() {
		return Attempt{}, false
	}
	if _, err := x.outcome(); err != nil {
		e := tkerr.From(err)
		return Attempt{At: x.endedAt(), Code: string(e.Code), Message: sanitize.String(e.Message, sanitize.DefaultMax)}, true
	}
	return Attempt{}, false
}

// Close cancels every session, waits up to Timing.CancelWait for the helpers to
// answer, then ends what is left: the service's context is cancelled (which closes
// every connection) and the helper processes are killed, and Close waits a little
// longer for the sessions to finish. Every call after it is refused. It is safe to
// call more than once.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	var cancels, kills []func()
	for _, x := range s.approvals {
		cancels, kills = append(cancels, x.Cancel), append(kills, x.kill)
	}
	for _, x := range s.setups {
		cancels, kills = append(cancels, x.Cancel), append(kills, x.kill)
	}
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	ended := make(chan struct{})
	go func() {
		s.live.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-s.o.After(s.timing.CancelWait):
		s.stop()
		for _, kill := range kills {
			kill()
		}
		select {
		case <-ended:
		case <-s.o.After(reapBound):
		}
	}
	s.stop()
}
