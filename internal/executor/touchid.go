package executor

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// TouchIDApp is the optional extension of App a process offers when it can start the
// Touch ID helper: the one approval service it owns. The executor finds it with a
// type assertion, so an App that does not offer it (the child's, a test's) is refused
// the Touch ID route with unsupported_target instead of failing to compile.
type TouchIDApp interface {
	App
	ApprovalService() *approval.Service
}

// touchIDRoute reports whether the plan takes the Touch ID route (decision D3) and
// returns the gate's approver block: the gate names the helper and no signature file
// sits beside the plan. A signature file that is there, or cannot be looked at, keeps
// the SSH route, which verifies it or says why it cannot.
func touchIDRoute(a App, st plan.Store, id string) (config.Approver, bool) {
	gateCfg, _ := a.GateConfig()
	ap, ok := gateCfg.TouchID()
	if !ok {
		return config.Approver{}, false
	}
	if _, err := os.Lstat(st.SignedPath(id)); !errors.Is(err, fs.ErrNotExist) {
		return config.Approver{}, false
	}
	return ap, true
}

// applyTouchID is ApplyPendingWith's Touch ID route (ruling C1). The helper approves
// the plan and makes the write itself; Go claims the plan before it asks, records the
// intent without an approval (none exists yet), and checks the helper's signature and
// the gate again before it records the result.
//
// The order is: a session still running for this plan is waited on, not asked again;
// the single-use marker; the approver must be pinned and the process must have an
// approval service; the plan's tags; the kill switch and the plan's expiry (the check
// that follows the helper cannot stop a write already made); the claim; the intent
// line; the helper. A refusal before the claim leaves the plan unused, and a claim
// whose intent line or session could not be made is released.
func applyTouchID(ctx context.Context, a App, st plan.Store, p plan.Plan, ap config.Approver, pendingAfter time.Duration) (plan.Plan, error) {
	var svc *approval.Service
	if ta, ok := a.(TouchIDApp); ok {
		svc = ta.ApprovalService()
	}
	if svc != nil {
		if live, ok := svc.LookupApprove(p.ID); ok && live.Running() {
			return waitForApproval(ctx, live, p, pendingAfter)
		}
	}
	if st.Used(p.ID) {
		return plan.Plan{}, tkerr.New(tkerr.PlanUsed, "plan "+p.ID+" has already been used", "a plan runs once; make a new plan for another change")
	}
	if !ap.Pinned() {
		return plan.Plan{}, tkerr.New(tkerr.ConfigInvalid, "the Touch ID approver is not set up, so no approval can be checked",
			"run setup_writes to set up the Touch ID approver")
	}
	if svc == nil {
		return plan.Plan{}, tkerr.New(tkerr.UnsupportedTarget, "this process cannot start the Touch ID helper",
			"approve the plan from tailkeeper on the Mac that has the helper")
	}
	if err := CheckPlanTags(p); err != nil {
		return plan.Plan{}, err
	}
	gateCfg, stateDir := a.GateConfig()
	if err := gate.CheckPlan(p, time.Now(), stateDir); err != nil {
		return plan.Plan{}, err
	}
	sealed, err := SealedBytes(p)
	if err != nil {
		return plan.Plan{}, err
	}
	if err := st.MarkUsed(p.ID); err != nil {
		return plan.Plan{}, err
	}
	if _, err := a.RecordIntent(p, plan.Approval{}); err != nil {
		return plan.Plan{}, errors.Join(err, st.ReleaseUsed(p.ID))
	}
	run := touchIDRun{a: a, st: st, p: p, sealed: sealed, gate: gateCfg}
	session, err := svc.Approve(approval.ApproveRequest{
		Key:               p.ID,
		HelperPath:        ap.Path(),
		TeamID:            ap.TeamID,
		PinnedKeyHash:     ap.KeySetHash,
		Sealed:            sealed,
		MinAssurance:      gate.MinAssurance(gateCfg, p.EffectiveTier),
		ExplainerModelled: len(p.Steps) > 0 && p.Steps[0].Tool == "device_set_tags",
	}, run.finalize)
	if err != nil {
		return plan.Plan{}, run.released(err)
	}
	return waitForApproval(ctx, session, p, pendingAfter)
}

// waitForApproval waits for a session. A session still running when pendingAfter has
// passed is not an error of the plan's: the call returns the loaded plan and
// approval.ErrPending, and the session goes on.
func waitForApproval(ctx context.Context, s *approval.Session[plan.Plan], p plan.Plan, pendingAfter time.Duration) (plan.Plan, error) {
	done, err := s.Wait(ctx, pendingAfter)
	if errors.Is(err, approval.ErrPending) {
		return p, err
	}
	return done, err
}

// touchIDRun is what a session's Finalize needs of the apply that started it. It runs
// on the session's goroutine, once, whether or not anyone is still waiting, and it
// takes no lock but the audit log's and the plan store's own.
type touchIDRun struct {
	a          App
	st         plan.Store
	p          plan.Plan
	sealed     []byte
	gate       config.Gate
	markDenied func(string) error
}

// finalize is the session's Finalize. A result that reports a write is checked and
// recorded; every other end is noWrite's (touchid_outcome.go). The check after a
// write is the signature over the exact sealed plan and the gate's look at the
// approval (gate.CheckApproval): the kill switch and the plan's expiry were checked
// before the helper was launched, and one that turned during the approval cannot
// take back a write already made, so it does not turn a verified write into
// outcome_unknown (plan review R1-5).
func (r touchIDRun) finalize(rep approver.ApproveReport, runErr error) (plan.Plan, error) {
	if runErr != nil || !rep.HasResult || !writeOutcome(rep.Result) {
		return r.noWrite(rep, runErr)
	}
	approved, checkErr := approver.CheckResult(rep.Keys, r.p.ID, r.sealed, rep.Result, time.Now())
	if checkErr == nil {
		checkErr = gate.CheckApproval(r.p, approved, r.gate)
	}
	result := touchIDResult(rep.Result, checkErr)
	out := r.p
	out.Results = []plan.Result{result}
	saveErr := r.st.SaveResult(r.p.ID, out.Results)
	recordErr := r.a.RecordResult(r.p, approved, result)
	return out, errors.Join(saveErr, recordErr)
}

// writeOutcome reports whether a helper's result says the helper reached the write:
// applied, precondition_failed, outcome_unknown, and a failed that carries a
// signature or a key class. The claim of a plan with one of them is never released.
// A failed with neither is the helper's own read failing before any approval window
// (Session.swift), which noWrite handles; one with either comes after the approval,
// and touchIDResult decides it: a verified 4xx is a refused write, and anything else
// is kept as a possible write (plan review R1-2).
func writeOutcome(r approver.ResultBody) bool {
	switch r.Outcome {
	case "applied", "precondition_failed", "outcome_unknown":
		return true
	case "failed":
		return len(r.Signature) > 0 || r.KeyClass != nil
	}
	return false
}

// touchIDResult maps a helper's write outcome to the plan's result (ruling C1). When
// the signature or the gate's second look refused the approval, the write may still
// have landed, so the result is outcome_unknown and names only the code of the
// refusal, never the helper's words. A failed that reaches here carries a signature
// or a key class (writeOutcome) and passed both checks, so the person approved: with
// a 4xx status it is the definite answer of an API that refused the one write, a
// finished failure, and with any other status it is outcome_unknown.
func touchIDResult(r approver.ResultBody, checkErr error) plan.Result {
	if checkErr != nil {
		return plan.Result{Status: plan.StatusOutcomeUnknown, HTTPStatus: r.Status,
			Detail: "approval_check_failed: " + codeOf(checkErr)}
	}
	switch r.Outcome {
	case "applied":
		return plan.Result{Status: plan.StatusApplied, HTTPStatus: r.Status}
	case "precondition_failed":
		return plan.Result{Status: plan.StatusFailed, HTTPStatus: r.Status, Detail: string(tkerr.PreconditionFailed)}
	case "failed":
		if r.Status >= 400 && r.Status < 500 {
			return plan.Result{Status: plan.StatusFailed, HTTPStatus: r.Status, Detail: string(failedCode(r.Status))}
		}
		return plan.Result{Status: plan.StatusOutcomeUnknown, HTTPStatus: r.Status,
			Detail: "outcome_unknown: the helper reported a failed write without a 4xx status, which is not proof that nothing was written; read the device"}
	}
	return plan.Result{Status: plan.StatusOutcomeUnknown, HTTPStatus: r.Status,
		Detail: "outcome_unknown: the helper could not tell whether the change landed; read the device"}
}
