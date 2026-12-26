package approver_test

import (
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// wantRefusalCodes is the tkerr code each refusal name earns (ruling C9). The
// table is written out here and not derived from the code under test, so a name
// that moves to another code fails a named row.
var wantRefusalCodes = map[string]tkerr.Code{
	"unsupported_tool":      tkerr.PlanInvalid,
	"lifetime_too_long":     tkerr.PlanInvalid,
	"expired":               tkerr.PlanExpired,
	"precondition_drift":    tkerr.PreconditionFailed,
	"kill_switch_on":        tkerr.KillSwitch,
	"rate_limited":          tkerr.WriteLimitExceeded,
	"suppressed_after_deny": tkerr.WriteLimitExceeded,
	"daily_cap":             tkerr.WriteLimitExceeded,
	"busy":                  tkerr.WriteLimitExceeded,
	"already_used":          tkerr.PlanUsed,
	"epoch_too_old":         tkerr.ApprovalDenied,
	"not_configured":        tkerr.ConfigInvalid,
	"wrong_key_class":       tkerr.ApprovalDenied,
	"state_unsaved":         tkerr.Internal,
	"presence_unavailable":  tkerr.ApprovalDenied,
	"bad_paste":             tkerr.ValidationFailed,
	"not_authenticated":     tkerr.ApprovalDenied,
	"over_scoped":           tkerr.ConfigInvalid,
	"scope_missing":         tkerr.ConfigInvalid,
	"wrong_scope":           tkerr.ConfigInvalid,
	"token_failed":          tkerr.TokenRejected,
	"store_failed":          tkerr.Internal,
	"keys_failed":           tkerr.Internal,
	"test_denied":           tkerr.ApprovalDenied,
	"proof_failed":          tkerr.SignatureInvalid,
	"already_configured":    tkerr.Conflict,
	"in_progress":           tkerr.Conflict,
	"cancelled":             tkerr.ApprovalDenied,
	"undo_incomplete":       tkerr.Internal,
}

// refusalResult is a result the helper sent as a refusal under name.
func refusalResult(name string) approver.ResultBody {
	return approver.ResultBody{Outcome: "refused", Refusal: name}
}

// Every name in the closed set earns its own code and its own message: a name
// that fell back to a shared sentence would tell the person nothing about what
// to do.
func TestRefusalErrorHasACodeAndADistinctMessageForEveryName(t *testing.T) {
	if len(wantRefusalCodes) != len(approver.Refusals) {
		t.Fatalf("the table names %d refusals, and Refusals holds %d", len(wantRefusalCodes), len(approver.Refusals))
	}
	seen := make(map[string]string, len(approver.Refusals))
	for _, name := range approver.Refusals {
		t.Run(name, func(t *testing.T) {
			want, ok := wantRefusalCodes[name]
			if !ok {
				t.Fatalf("the table has no code for %s", name)
			}
			e := wantCode(t, approver.RefusalError(refusalResult(name)), want)
			if e.Message == "" || e.Hint == "" {
				t.Errorf("%s earns message %q and hint %q, and both say what to do", name, e.Message, e.Hint)
			}
			if other, shared := seen[e.Message]; shared {
				t.Errorf("%s and %s share the message %q", name, other, e.Message)
			}
			seen[e.Message] = name
		})
	}
}

// The texts that tell a person what to do carry the words the ruling names.
func TestRefusalErrorSaysWhatToDo(t *testing.T) {
	for _, c := range []struct {
		name string
		want []string
	}{
		{"epoch_too_old", []string{"reinstall"}},
		{"not_configured", []string{"setup_writes"}},
		{"wrong_key_class", []string{"fingerprint", "admin console", "password opt-in"}},
		{"presence_unavailable", []string{"fingerprint", "admin console", "password opt-in"}},
		{"undo_incomplete", []string{"Remove", "settings window"}},
		{"over_scoped", []string{"devices:core", "Devices: Core write only"}},
		{"scope_missing", []string{"no scope", "Devices: Core write only"}},
		{"wrong_scope", []string{"not exactly devices:core", "Devices: Core write only"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := tkerr.From(approver.RefusalError(refusalResult(c.name)))
			text := e.Message + " " + e.Hint
			for _, word := range c.want {
				if !strings.Contains(text, word) {
					t.Errorf("%s says %q, and it does not hold %q", c.name, text, word)
				}
			}
		})
	}
}

// An older helper build still sends not_configured for a setup that did not
// finish, so Go keeps handling that name.
func TestRefusalErrorStillHandlesNotConfiguredFromAnOlderHelper(t *testing.T) {
	e := wantCode(t, approver.RefusalError(refusalResult("not_configured")), tkerr.ConfigInvalid)
	if !strings.Contains(e.Hint, "setup_writes") {
		t.Errorf("hint = %q, want it to name setup_writes", e.Hint)
	}
}

// The two refusals that end on a clock carry the helper's delay; no other name
// does, and a delay no result could carry is cut to what one may be.
func TestRefusalErrorCarriesTheRetryDelay(t *testing.T) {
	for _, name := range []string{"rate_limited", "suppressed_after_deny"} {
		t.Run(name, func(t *testing.T) {
			r := approver.ResultBody{Outcome: "refused", Refusal: name, RetryAfterSeconds: 90}
			e := tkerr.From(approver.RefusalError(r))
			if e.RetryAfterSeconds != 90 || e.RetryAfter != 90*time.Second {
				t.Errorf("%s carries %d s and %v, want 90 s", name, e.RetryAfterSeconds, e.RetryAfter)
			}
			if !strings.Contains(e.Message, "90 s") {
				t.Errorf("%s says %q, and the text a person reads names the wait", name, e.Message)
			}
			none := tkerr.From(approver.RefusalError(refusalResult(name)))
			if none.RetryAfterSeconds != 0 || none.RetryAfter != 0 {
				t.Errorf("%s with no delay carries %d s and %v, want none", name, none.RetryAfterSeconds, none.RetryAfter)
			}
		})
	}
	for _, name := range []string{"busy", "daily_cap", "expired", "cancelled"} {
		r := approver.ResultBody{Outcome: "refused", Refusal: name, RetryAfterSeconds: 90}
		if e := tkerr.From(approver.RefusalError(r)); e.RetryAfterSeconds != 0 || e.RetryAfter != 0 {
			t.Errorf("%s carries %d s and %v, and only the two clock refusals carry a delay", name, e.RetryAfterSeconds, e.RetryAfter)
		}
	}
	over := approver.ResultBody{Outcome: "refused", Refusal: "rate_limited", RetryAfterSeconds: approver.MaxRetryAfterSeconds + 1}
	if e := tkerr.From(approver.RefusalError(over)); e.RetryAfterSeconds != approver.MaxRetryAfterSeconds {
		t.Errorf("a delay over a day carries %d s, want %d", e.RetryAfterSeconds, approver.MaxRetryAfterSeconds)
	}
	negative := approver.ResultBody{Outcome: "refused", Refusal: "rate_limited", RetryAfterSeconds: -5}
	if e := tkerr.From(approver.RefusalError(negative)); e.RetryAfterSeconds != 0 {
		t.Errorf("a negative delay carries %d s, want none", e.RetryAfterSeconds)
	}
}

// A name outside the closed set is a helper this build cannot read, and nothing
// the helper wrote reaches the message.
func TestRefusalErrorRefusesAnUnknownName(t *testing.T) {
	for _, name := range []string{"mystery-name", "", "BUSY"} {
		e := wantCode(t, approver.RefusalError(refusalResult(name)), tkerr.Internal)
		if name != "" && (strings.Contains(e.Message, name) || strings.Contains(e.Hint, name)) {
			t.Errorf("the error for %q echoes the name: %q (hint %q)", name, e.Message, e.Hint)
		}
	}
}

// Only a refused outcome is a refusal: any other outcome is a caller mistake,
// even when it names a refusal.
func TestRefusalErrorOfANonRefusedResult(t *testing.T) {
	for _, outcome := range approver.Outcomes {
		if outcome == "refused" {
			continue
		}
		r := approver.ResultBody{Outcome: outcome, Refusal: "busy"}
		_ = wantCode(t, approver.RefusalError(r), tkerr.Internal)
	}
	_ = wantCode(t, approver.RefusalError(approver.ResultBody{Outcome: "mystery"}), tkerr.Internal)
}
