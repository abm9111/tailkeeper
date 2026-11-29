package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// childStep is a step the child's checkStep accepts: one tag operation for the
// device the arguments name.
func childStep(t *testing.T, device string, operations ...string) (plan.Step, tagArgs) {
	t.Helper()
	args, err := json.Marshal(tagArgs{Device: device, Tags: []string{"tag:b"}})
	if err != nil {
		t.Fatal(err)
	}
	return plan.Step{
		Tool: "device_set_tags", Credential: "write",
		Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
		Args:         args, Operations: operations,
	}, tagArgs{Device: device, Tags: []string{"tag:b"}}
}

// The child sends exactly the one operation the plan lists: an operation it does
// not list, or a second one, is refused before any request.
func TestCheckStepRefusesAnyOperationButThePlansOne(t *testing.T) {
	const device = "nAAAA11CNTRL"
	want := "POST /api/v2/device/" + device + "/tags"
	step, in := childStep(t, device, want)
	if err := checkStep(step, in); err != nil {
		t.Fatalf("the plan's own operation was refused: %v", err)
	}
	for _, operations := range [][]string{
		nil,
		{"POST /api/v2/device/nBBBB22CNTRL/tags"},
		{want, "PUT /api/v2/device/" + device},
		{"POST /api/v2/device/" + device + "/tags/"},
		{"DELETE /api/v2/device/" + device},
	} {
		step, in := childStep(t, device, operations...)
		err := checkStep(step, in)
		if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanInvalid {
			t.Errorf("checkStep(%q) = %v, want plan_invalid", operations, err)
		}
	}
}

// A result whose status this format does not know is outcome_unknown: an apply
// must never report it applied.
func TestResultFromChildNormalisesAnUnknownStatus(t *testing.T) {
	r := resultFromChild([]byte(`{"status":"partially_applied"}`+"\n"), nil)
	if r.Status != plan.StatusOutcomeUnknown {
		t.Fatalf("status = %q, want outcome_unknown", r.Status)
	}
	r = resultFromChild([]byte(`{"status":"applied"}`+"\n"), nil)
	if r.Status != plan.StatusApplied {
		t.Fatalf("status = %q, want applied", r.Status)
	}
}

// A child's standard error reaches the result as text a person reads: an escape
// sequence is rendered visibly, never interpreted by the terminal that shows the
// result.
func TestResultFromChildSanitisesItsStandardError(t *testing.T) {
	r := resultFromChild([]byte("not a result\n"), []byte("bad \x1b[31mred\x1b[0m\n"))
	if strings.Contains(r.Detail, "\x1b") {
		t.Fatalf("the detail carries a raw escape: %q", r.Detail)
	}
	if !strings.Contains(r.Detail, `\u{001B}`) {
		t.Errorf("the detail does not render the escape visibly: %q", r.Detail)
	}
}

// An apply with no result is outcome_unknown, never applied; a failed result keeps
// the code its detail names, so a precondition failure and a vanished target exit
// 4 and an unknown write exits 11.
func TestOutcomeErrorNamesTheResultCode(t *testing.T) {
	p := plan.Plan{ID: "0123456789ab"}
	if err := OutcomeError(p); err == nil {
		t.Fatal("an apply with no result reported success")
	} else if e, ok := tkerr.As(err); !ok || e.Code != tkerr.OutcomeUnknown {
		t.Fatalf("an apply with no result = %v, want outcome_unknown", err)
	}
	for _, c := range []struct {
		status, detail string
		want           tkerr.Code
	}{
		{"applied", "", ""},
		{"failed", "precondition_failed", tkerr.PreconditionFailed},
		{"failed", "target_gone", tkerr.TargetGone},
		{"failed", "signature_required", tkerr.SignatureRequired},
		{"failed", "signature_invalid", tkerr.SignatureInvalid},
		{"failed", "kill_switch", tkerr.KillSwitch},
		{"failed", "plan_expired", tkerr.PlanExpired},
		{"failed", "token_rejected", tkerr.TokenRejected},
		{"failed", "the API said no", tkerr.APIError},
		{"outcome_unknown", "outcome_unknown: the change landed (upstream_unavailable)", tkerr.OutcomeUnknown},
		{"partially_applied", "", tkerr.OutcomeUnknown},
	} {
		p.Results = []plan.Result{{Step: 0, Status: c.status, Detail: c.detail}}
		err := OutcomeError(p)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s %q = %v, want no error", c.status, c.detail, err)
			}
			continue
		}
		e, ok := tkerr.As(err)
		if !ok || e.Code != c.want {
			t.Errorf("%s %q = %v, want %s", c.status, c.detail, err, c.want)
			continue
		}
		if c.detail != "" && !strings.Contains(e.Message, c.detail) {
			t.Errorf("%s %q: the message does not print the detail: %q", c.status, c.detail, e.Message)
		}
		if tkerr.ExitCode(err) != wantExitOf(c.want) {
			t.Errorf("%s %q exits %d, want %d", c.status, c.detail, tkerr.ExitCode(err), wantExitOf(c.want))
		}
	}
}

func wantExitOf(c tkerr.Code) int { return tkerr.ExitCode(tkerr.New(c, "m", "")) }

// An error joined after the write (an audit line that could not be written) still
// carries what the child reported, so a caller that shows only the error tells the
// owner whether the change landed.
func TestWithResultsKeepsTheOutcomeInTheError(t *testing.T) {
	p := plan.Plan{ID: "0123456789ab", Results: []plan.Result{{Step: 0, Status: "applied"}}}
	base := tkerr.New(tkerr.AuditUnavailable, "the result line could not be written", "run `tailkeeper doctor`")
	got := WithResults(base, p)
	e, ok := tkerr.As(got)
	if !ok || e.Code != tkerr.AuditUnavailable {
		t.Fatalf("err = %v, want the joined code", got)
	}
	if !strings.Contains(e.Message, "applied") || !strings.Contains(e.Message, "the result line could not be written") {
		t.Errorf("message = %q, want the result and the original message", e.Message)
	}
	if WithResults(nil, p) != nil {
		t.Error("WithResults invented an error")
	}
	if got := WithResults(base, plan.Plan{ID: p.ID}); got == nil || got.Error() != base.Error() {
		t.Errorf("WithResults changed an error for a plan with no result: %v", got)
	}
}

// The child inherits the variables it needs to run and nothing else: a read
// credential or the privacy key set in the parent must never reach it.
func TestChildEnvIsAnAllowlist(t *testing.T) {
	env := childEnv([]string{
		"PATH=/usr/bin", "HOME=/home/owner", "USER=owner", "LOGNAME=owner", "TMPDIR=/tmp",
		"LANG=C", "LC_ALL=C", "TZ=UTC",
		"TAILKEEPER_READ_CLIENT_ID=test-client-id", "TAILKEEPER_READ_CLIENT_SECRET=test-client-secret",
		"TAILKEEPER_PRIVACY_KEY=0000", "TAILKEEPER_REEXEC=0", "SOME_OTHER=1",
	})
	got := strings.Join(env, "\n")
	for _, want := range []string{"PATH=/usr/bin", "HOME=/home/owner", "USER=owner", "LOGNAME=owner", "TMPDIR=/tmp", "LANG=C", "LC_ALL=C", "TZ=UTC"} {
		if !strings.Contains(got, want) {
			t.Errorf("the child environment lacks %q: %v", want, env)
		}
	}
	for _, unwanted := range []string{"TAILKEEPER_READ_CLIENT_ID", "TAILKEEPER_READ_CLIENT_SECRET", "TAILKEEPER_PRIVACY_KEY", "SOME_OTHER"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("the child environment carries %s: %v", unwanted, env)
		}
	}
	if count := strings.Count(got, "TAILKEEPER_REEXEC="); count != 1 || !strings.Contains(got, "TAILKEEPER_REEXEC=1") {
		t.Errorf("TAILKEEPER_REEXEC appears %d times in %v, want exactly =1", count, env)
	}
}

// A child that floods its output cannot make the parent hold it: stdout and stderr
// keep their caps and count the rest away.
func TestCappedBufferKeepsItsCap(t *testing.T) {
	b := &cappedBuffer{max: 16}
	for i := 0; i < 4; i++ {
		if n, err := b.Write(bytes.Repeat([]byte("x"), 10)); n != 10 || err != nil {
			t.Fatalf("Write = %d, %v, want the whole length and no error", n, err)
		}
	}
	if got := len(b.Bytes()); got != 16 {
		t.Errorf("kept %d bytes, want 16", got)
	}
	if !b.Truncated() {
		t.Error("the buffer did not record that it cut its input")
	}
	if got := b.Overflow(); got != 24 {
		t.Errorf("dropped %d bytes, want 24", got)
	}
}

// The child timeout is the five minutes a one-request plan may take.
func TestChildTimeoutIsFiveMinutes(t *testing.T) {
	if childTimeout != 5*time.Minute {
		t.Errorf("childTimeout = %s, want 5m", childTimeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		t.Error("no deadline")
	}
	_ = os.Getenv
}
