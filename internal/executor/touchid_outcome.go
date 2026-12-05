package executor

import (
	"errors"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// noWrite is the end of a session that reached no write, or lost the answer to one
// (rulings C5, C6 and C14, decisions D4 and D10). Each row of the table names what
// happens to the claim, what the audit log says and what the caller is told:
//
//   - denied: the plan is marked denied for good, then the claim is released; when the
//     marker cannot be written the claim is kept. Audited denied. approval_denied.
//   - refused, early or after the plan: released, audited not_run, the refusal's own error.
//   - not_run with a signature or a key class: the person approved and the helper
//     could not write. Released, audited not_run, upstream_unavailable.
//   - not_run after a cancel from Go: released, audited not_run, approval_denied that
//     says the approval was cancelled.
//   - not_run with none of those: the helper's own bound ran out. Released, audited
//     not_run, approval_timeout.
//   - a wait that ended after a cancel: released, audited not_run, approval_timeout.
//   - an error before the approve frame was written whole: released, audited not_run,
//     the error.
//   - every other end, which is an error or a close after the plan was sent, and a
//     wait Go ended without a cancel: the helper may have written. The claim is kept,
//     outcome_unknown is saved and audited, and the error is outcome_unknown.
//
// No row saves a result file except the last. A result that reports a write never
// reaches here, and the claim of a plan the helper may have written is never released.
func (r touchIDRun) noWrite(rep approver.ApproveReport, runErr error) (plan.Plan, error) {
	switch {
	case rep.HasResult && rep.Result.Outcome == "denied":
		return plan.Plan{}, r.denied()
	case rep.HasResult && rep.Result.Outcome == "refused":
		return plan.Plan{}, r.released(approver.RefusalError(rep.Result))
	case rep.HasResult && rep.Result.Outcome == "not_run":
		return plan.Plan{}, r.released(notRunError(rep))
	case rep.TimedOut && rep.CancelSent:
		return plan.Plan{}, r.released(approvalTimeoutError())
	case runErr != nil && !rep.ApproveSent:
		return plan.Plan{}, r.released(beforeSendError(runErr))
	}
	return r.unknown(rep)
}

// released audits that nothing was written, releases the claim so the plan can be
// applied again, and returns cause with whatever the audit line or the release
// reported. The release is tried whether or not the line was written: no write
// happened, and a plan left claimed would only be stuck.
func (r touchIDRun) released(cause error) error {
	recordErr := r.a.RecordResult(r.p, plan.Approval{}, plan.Result{Status: plan.StatusNotRun})
	releaseErr := r.st.ReleaseUsed(r.p.ID)
	return errors.Join(cause, recordErr, releaseErr)
}

// denied marks the plan denied, audits denied and releases the claim. The marker
// comes first and decides the rest: when it cannot be written the claim is kept, so a
// plan whose deny was lost still cannot be applied again, and the failure is joined to
// the error.
func (r touchIDRun) denied() error {
	markErr := r.st.MarkDenied(r.p.ID)
	recordErr := r.a.RecordResult(r.p, plan.Approval{}, plan.Result{Status: plan.StatusDenied})
	var releaseErr error
	if markErr == nil {
		releaseErr = r.st.ReleaseUsed(r.p.ID)
	}
	return errors.Join(deniedError(r.p.ID), markErr, recordErr, releaseErr)
}

// unknown keeps the claim of a plan the helper may have written and saves
// outcome_unknown as its result, which the audit line carries too. The detail is
// Go's own words, never the helper's.
func (r touchIDRun) unknown(rep approver.ApproveReport) (plan.Plan, error) {
	why := "the channel to the helper failed after the plan was sent"
	if rep.TimedOut {
		why = "the helper did not answer in time after the plan was sent"
	}
	result := plan.Result{Status: plan.StatusOutcomeUnknown, Detail: "outcome_unknown: " + why + "; read the device"}
	out := r.p
	out.Results = []plan.Result{result}
	saveErr := r.st.SaveResult(r.p.ID, out.Results)
	recordErr := r.a.RecordResult(r.p, plan.Approval{}, result)
	cause := tkerr.New(tkerr.OutcomeUnknown, why+"; read the device",
		"read the device before you make another plan: the change may have been written")
	return out, errors.Join(cause, saveErr, recordErr)
}

// deniedError is what a person's deny, and every later apply of the plan, reports.
func deniedError(id string) error {
	return tkerr.New(tkerr.ApprovalDenied, "the person denied plan "+id+", and a denied plan is not applied again",
		"make a new plan")
}

// cancelledError is a cancel that was answered before anyone answered the window.
func cancelledError() error {
	return tkerr.New(tkerr.ApprovalDenied, "the approval was cancelled before anyone answered",
		"apply the plan again when someone can answer the approval window")
}

// approvalTimeoutError is the window nobody answered in time.
func approvalTimeoutError() error {
	return tkerr.New(tkerr.ApprovalTimeout, "nobody answered the approval window in time",
		"apply the plan again and answer the window")
}

// notRunError says why a not_run result ran nothing. A signature or a key class means
// a person approved and the helper then could not read the device or get a token.
// Without them, a cancel Go sent is a cancel, and anything else is the helper's own
// bound running out: never a deny.
func notRunError(rep approver.ApproveReport) error {
	switch {
	case len(rep.Result.Signature) > 0 || rep.Result.KeyClass != nil:
		return tkerr.New(tkerr.UpstreamUnavailable,
			"approved but not run: the helper could not read the device or get a token; nothing was written",
			"apply the plan again; if it keeps failing, check the device and the write client in the admin console")
	case rep.CancelSent:
		return cancelledError()
	}
	return approvalTimeoutError()
}

// beforeSendError is the error of a session that ended before the plan was written to
// the helper. Go's own cancel is a cancel; every other error is reported as it is.
func beforeSendError(err error) error {
	if errors.Is(err, approver.ErrCancelled) {
		return cancelledError()
	}
	return err
}
