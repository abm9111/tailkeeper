package approver

import (
	"strconv"
	"time"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// refusalText is what one refusal name earns: a code, a message that says in
// plain words what the helper refused, and a hint that says the one thing to do.
// Both texts are fixed here. The name from the wire only selects a row, and no
// byte the helper wrote reaches a message (ruling C9).
type refusalText struct {
	code    tkerr.Code
	message string
	hint    string
}

// scopeHint is the way out of the three scope refusals: a new write client with
// the one permission tailkeeper may hold.
const scopeHint = "in the admin console create a new OAuth client with Devices: Core write only, then run setup_writes again"

// fingerprintHint is the way out when a tier needs a fingerprint this Mac cannot
// give (R7).
const fingerprintHint = "make the change in the admin console, or turn on the helper's password opt-in in its settings window"

// refusalTable has one row for every name in Refusals. The test that loops over
// Refusals fails for a name without a row, and for two rows with one message.
var refusalTable = map[string]refusalText{
	"unsupported_tool": {tkerr.PlanInvalid,
		"the helper does not handle the tool this plan uses",
		"make a new plan with device_set_tags, the one tool the helper handles"},
	"lifetime_too_long": {tkerr.PlanInvalid,
		"the plan stays valid for longer than a day, and the helper refuses a plan that long",
		"make a new plan; a plan lasts one day at most"},
	"expired": {tkerr.PlanExpired,
		"the plan had expired by the time the helper looked at it",
		"make a new plan from the current state"},
	"precondition_drift": {tkerr.PreconditionFailed,
		"the device's tags changed since the plan was made, so the helper refused to write",
		"make a new plan from the current state of the device"},
	"kill_switch_on": {tkerr.KillSwitch,
		"changes are turned off in the helper itself, which has its own switch",
		"turn changes back on in the helper's settings window, then approve the plan again"},
	"rate_limited": {tkerr.WriteLimitExceeded,
		"the helper shows only a few approval windows in ten minutes, and that limit is used up",
		"wait the retryAfterSeconds this error carries, then approve the plan again"},
	"suppressed_after_deny": {tkerr.WriteLimitExceeded,
		"someone denied a change a moment ago, so the helper shows no approval window for a while",
		"wait the retryAfterSeconds this error carries, then approve the plan again"},
	"daily_cap": {tkerr.WriteLimitExceeded,
		"the helper's limit of approval windows for one day is used up",
		"try again tomorrow, or make the change in the admin console"},
	"busy": {tkerr.WriteLimitExceeded,
		"the helper is already showing another approval window",
		"answer or close the window that is open, then approve the plan again"},
	"already_used": {tkerr.PlanUsed,
		"the helper has already used this plan",
		"make a new plan for another change"},
	"epoch_too_old": {tkerr.ApprovalDenied,
		"the helper is older than this tailkeeper accepts",
		"reinstall the tailkeeper Approver app from the same release as tailkeeper"},
	"not_configured": {tkerr.ConfigInvalid,
		"the helper is not set up for changes on this Mac, or it is an older build that reports every setup failure this way",
		oldHelperHint},
	"wrong_key_class": {tkerr.ApprovalDenied,
		"the approval used a key this change does not accept, because the plan's tier needs a fingerprint",
		fingerprintHint},
	"state_unsaved": {tkerr.Internal,
		"the helper could not save its state, so nothing was changed",
		"try again, and report it to the owner if it happens twice"},
	"presence_unavailable": {tkerr.ApprovalDenied,
		"the plan's tier needs a fingerprint, and this Mac cannot give one",
		fingerprintHint},
	"bad_paste": {tkerr.ValidationFailed,
		"the client ID or the secret pasted into the helper window is not in a shape the helper accepts",
		"run setup_writes again and paste the client ID and the secret exactly as the admin console shows them"},
	"not_authenticated": {tkerr.ApprovalDenied,
		"the Mac's owner did not confirm setup with Touch ID or the Mac password",
		"run setup_writes again and confirm when the system asks"},
	"over_scoped": {tkerr.ConfigInvalid,
		"the write client's scope is devices:core and more, and tailkeeper accepts a client that can do no more than that",
		scopeHint},
	"scope_missing": {tkerr.ConfigInvalid,
		"the write client's token names no scope, so tailkeeper cannot tell what the client may do",
		scopeHint},
	"wrong_scope": {tkerr.ConfigInvalid,
		"the write client's scope is not exactly devices:core",
		scopeHint},
	"token_failed": {tkerr.TokenRejected,
		"Tailscale did not give the helper a token for the write client",
		"check the client ID and the secret in the admin console, then run setup_writes again"},
	"store_failed": {tkerr.Internal,
		"the helper could not store the write client's secret in the Keychain, so setup stopped",
		"run setup_writes again, and report it to the owner if it fails twice"},
	"keys_failed": {tkerr.Internal,
		"the helper could not create its approval keys, so setup stopped",
		"run setup_writes again, and report it to the owner if it fails twice"},
	"test_denied": {tkerr.ApprovalDenied,
		"the test approval at the end of setup was denied",
		"run setup_writes again and approve the test when it appears"},
	"proof_failed": {tkerr.SignatureInvalid,
		"a key the helper created did not prove itself in the test at the end of setup",
		"run setup_writes again, and report it to the owner if it fails twice"},
	"already_configured": {tkerr.Conflict,
		"the helper is already set up on this Mac",
		"to set it up again, run Remove in the helper's settings window first"},
	"in_progress": {tkerr.Conflict,
		"another setup is already running in the helper",
		"finish or close the setup window that is open, then run setup_writes again"},
	"cancelled": {tkerr.ApprovalDenied,
		"the setup window was closed before setup finished",
		"run setup_writes again to start over"},
	"undo_incomplete": {tkerr.Internal,
		"setup stopped and could not remove everything it had stored",
		"open the helper's settings window and run Remove, then run setup_writes again"},
}

// RefusalError turns a refused result into the tkerr error a caller returns
// (ruling C9). Each name in Refusals has its own code and its own message. The
// two refusals that end on a clock, rate_limited and suppressed_after_deny,
// carry the helper's delay, cut to what a result may name.
//
// A result that is not a refusal, and a name outside the closed set, are
// internal_error: the second is a helper this build cannot read, and its name is
// never repeated in the message.
func RefusalError(r ResultBody) error {
	if r.Outcome != "refused" {
		return tkerr.New(tkerr.Internal, "the helper's result is not a refusal", helperProtocolHint)
	}
	row, ok := refusalTable[r.Refusal]
	if !ok {
		return tkerr.New(tkerr.Internal, "the helper refused for a reason this tailkeeper does not know", helperProtocolHint)
	}
	e := tkerr.New(row.code, row.message, row.hint)
	if r.Refusal == "rate_limited" || r.Refusal == "suppressed_after_deny" {
		if seconds := min(max(r.RetryAfterSeconds, 0), MaxRetryAfterSeconds); seconds > 0 {
			e.Message += ", try again in " + strconv.Itoa(seconds) + " s"
			e.RetryAfterSeconds = seconds
			e.RetryAfter = time.Duration(seconds) * time.Second
		}
	}
	return e
}
