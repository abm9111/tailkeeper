package executor

import (
	"errors"
	"strconv"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// noWrite is the end of a session that reached no write, or lost the answer to one
// (rulings C5, C6 and C14, decisions D4 and D10, plan review R1-1 to R1-3). Each row
// of the table names what happens to the claim, what the audit log says and what the
// caller is told:
//
//   - denied after the plan was sent: the plan is marked denied for good, then the
//     claim is released; when the marker cannot be written the claim is kept. Audited
//     denied. approval_denied.
//   - denied before the plan was sent: no person saw the plan, so it is not a deny.
//     Released, audited not_run, internal_error.
//   - refused, early or after the plan: released, audited not_run, the refusal's own error.
//   - not_run with a signature or a key class: the person approved and the helper
//     could not write. Released, audited not_run, upstream_unavailable.
//   - not_run after a cancel from Go: released, audited not_run, approval_denied that
//     says the approval was cancelled.
//   - not_run with none of those: the helper's own bound ran out. Released, audited
//     not_run, approval_timeout.
//   - failed with no signature and no key class: the helper's own read failed before
//     an approval window opened. Released, audited failed with the HTTP status,
//     target_gone for 404 and api_error for every other status.
//   - an error before the approve frame was written whole: released, audited not_run,
//     the error.
//   - every other end, which is an error or a close after the plan was sent, and a
//     wait Go ended, with or without a cancel: the helper may have written, and it
//     does not stop a write it has started. The claim is kept, outcome_unknown is
//     saved and audited, and the error is outcome_unknown.
//
// No row saves a result file except the last. A result that reports a write never
// reaches here, and the claim of a plan the helper may have written is never released.
func (r touchIDRun) noWrite(rep approver.ApproveReport, runErr error) (plan.Plan, error) {
	outcome := ""
	if rep.HasResult {
		outcome = rep.Result.Outcome
	}
	switch outcome {
	case "denied":
		if rep.ApproveSent {
			return plan.Plan{}, r.denied()
		}
		return plan.Plan{}, r.released(earlyDeniedError())
	case "refused":
		return plan.Plan{}, r.released(approver.RefusalError(rep.Result))
	case "not_run":
		return plan.Plan{}, r.released(notRunError(rep))
	case "failed":
		return plan.Plan{}, r.failedBeforeAnyWrite(rep.Result)
	}
	if runErr != nil && !rep.ApproveSent {
		return plan.Plan{}, r.released(beforeSendError(runErr))
	}
	return r.unknown(rep)
}

// released audits that nothing was written, releases the claim so the plan can be
// applied again, and returns cause with whatever the audit line or the release
// reported. The release is tried whether or not the line was written: no write
// happened, and a plan left claimed would only be stuck.
func (r touchIDRun) released(cause error) error {
	return r.releasedAs(cause, plan.Result{Status: plan.StatusNotRun})
}

// releasedAs is released with the audit line's result named by the caller.
func (r touchIDRun) releasedAs(cause error, result plan.Result) error {
	recordErr := r.a.RecordResult(r.p, plan.Approval{}, result)
	releaseErr := r.st.ReleaseUsed(r.p.ID)
	return errors.Join(cause, recordErr, releaseErr)
}

// failedBeforeAnyWrite ends a helper's failed result that carries no signature and no
// key class: the helper reads the plan, its state, the credentials and the device
// before it opens a window, and a write it knows was refused carries the approval's
// signature. Nothing was written, so the claim is released, and the audit line says
// failed with the HTTP status the helper saw.
func (r touchIDRun) failedBeforeAnyWrite(res approver.ResultBody) error {
	return r.releasedAs(failedError(res.Status),
		plan.Result{Status: plan.StatusFailed, HTTPStatus: res.Status, Detail: string(failedCode(res.Status))})
}

// failedCode is the code a helper's failed result has: target_gone for a 404, and
// api_error for every other status, or none.
func failedCode(status int) tkerr.Code {
	if status == 404 {
		return tkerr.TargetGone
	}
	return tkerr.APIError
}

// denied marks the plan denied, audits denied and releases the claim. The marker
// comes first and decides the rest: when it cannot be written the claim is kept, so a
// plan whose deny was lost still cannot be applied again, and the failure is joined to
// the error.
func (r touchIDRun) denied() error {
	mark := r.st.MarkDenied
	if r.markDenied != nil {
		mark = r.markDenied
	}
	markErr := mark(r.p.ID)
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
	switch {
	case rep.TimedOut && rep.CancelSent:
		why = "the helper did not answer the cancel in time after the plan was sent"
	case rep.TimedOut:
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

// earlyDeniedError is a deny that came before the plan was sent: the helper cannot
// have shown the plan to anyone, so no person denied it.
func earlyDeniedError() error {
	return tkerr.New(tkerr.Internal, "the helper answered before it saw the plan, so nobody denied it",
		"apply the plan again; if it keeps happening, the helper is not working as tailkeeper expects")
}

// failedError is what a helper's failed result with no signature reports: the device
// is gone for a 404, and every other status, or none, is a failure the helper hit
// reading before it asked anyone. Nothing was written.
func failedError(status int) error {
	if failedCode(status) == tkerr.TargetGone {
		return tkerr.New(tkerr.TargetGone, "the helper could not find the device (HTTP 404); nothing was written",
			"make a new plan if the device comes back")
	}
	where := "the helper could not read the plan or its own state"
	if status != 0 {
		where = "Tailscale refused a request the helper made before the approval window (HTTP " + strconv.Itoa(status) + ")"
	}
	return tkerr.New(tkerr.APIError, where+"; nothing was written",
		"check the write client in the admin console, then apply the plan again")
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
