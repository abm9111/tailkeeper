//go:build !windows

package executor_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// touchIDTeam is the made-up Team ID the approver block is pinned with, and
// touchIDPlanID the ID of the plan approvedPlan saves. The fake helper ignores
// the Team ID: no helper is started and no signature is checked by the system.
const (
	touchIDTeam   = "ABCDE12345"
	touchIDPlanID = "0123456789ab"
)

// touchIDTiming gives every wait of a session room on a loaded machine.
var touchIDTiming = approver.Timing{Hello: 5 * time.Second, ResultBound: 30 * time.Second, CancelWait: 5 * time.Second}

// touchIDStub is the executor.App of the Touch ID tests: stubApp, an approval
// service over the fake helper, and the audit fields of every line the executor
// asked it to write, so a test can read what each line would carry.
type touchIDStub struct {
	*stubApp
	svc          *approval.Service
	intentFields []map[string]any
	resultFields []map[string]any
}

func (s *touchIDStub) ApprovalService() *approval.Service { return s.svc }

func (s *touchIDStub) RecordIntent(p plan.Plan, a plan.Approval) (plan.IntentRecord, error) {
	s.intentFields = append(s.intentFields, plan.AuditFields(p, a))
	return s.stubApp.RecordIntent(p, a)
}

func (s *touchIDStub) RecordResult(p plan.Plan, a plan.Approval, r plan.Result) error {
	s.resultFields = append(s.resultFields, plan.AuditFields(p, a))
	return s.stubApp.RecordResult(p, a, r)
}

// newTouchIDStub makes the stub over the fake helper f, with an approver block
// pinned to f's keys. The service is closed when the test ends.
func newTouchIDStub(t *testing.T, f *helpertest.Fake, cfg *config.Loaded) *touchIDStub {
	t.Helper()
	svc := approval.New(approval.Options{NewLauncher: f.Factory(), Timing: touchIDTiming})
	t.Cleanup(svc.Close)
	s := &touchIDStub{stubApp: newStub(t, cfg), svc: svc}
	s.stubApp.gate.Approver = &config.Approver{Kind: config.KindTouchID, TeamID: touchIDTeam, KeySetHash: f.PinnedHash()}
	return s
}

// touchIDCase is a fake helper, the stub over it and a store holding one unsigned plan.
type touchIDCase struct {
	fake *helpertest.Fake
	app  *touchIDStub
	st   plan.Store
}

// newTouchIDCaseFor makes a case whose plan save writes. set changes the fake before
// its first launch, because the pinned hash depends on its key class.
func newTouchIDCaseFor(t *testing.T, b helpertest.Behaviour, set func(*helpertest.Fake), save func(plan.Store)) touchIDCase {
	t.Helper()
	f := helpertest.New(t, b)
	if set != nil {
		set(f)
	}
	st := testStore(t)
	save(st)
	return touchIDCase{fake: f, app: newTouchIDStub(t, f, nil), st: st}
}

// newTouchIDCase is newTouchIDCaseFor with the one-step tag plan approvedPlan saves,
// unsigned.
func newTouchIDCase(t *testing.T, b helpertest.Behaviour, set func(*helpertest.Fake)) touchIDCase {
	t.Helper()
	return newTouchIDCaseFor(t, b, set, func(st plan.Store) {
		approvedPlan(t, nil, st, false, []string{"tag:a"}, []string{"tag:b"})
	})
}

// apply applies the plan with the Touch ID route and waits for the helper.
func (c touchIDCase) apply() (plan.Plan, error) {
	return executor.ApplyWith(context.Background(), c.app, c.st, touchIDPlanID, nil)
}

// savePlanWithTool saves an unsigned one-step plan whose step runs tool.
func savePlanWithTool(t *testing.T, st plan.Store, tool string) {
	t.Helper()
	now := time.Now().UTC()
	p := plan.Plan{
		Version: plan.Version, ID: touchIDPlanID, Context: "p", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: tool, Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:b"]}`),
			Precondition: plan.Precondition{Kind: "projection", Value: projection([]string{"tag:a"})},
			PreImage:     json.RawMessage(`["tag:a"]`), Undo: "restore_pre_image", Summary: "Another tool",
			Operations: []string{},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
}

// approveBody is the body of the approve frame the fake received, and fails the
// test when it received none.
func approveBody(t *testing.T, f *helpertest.Fake) approver.ApproveBody {
	t.Helper()
	for _, frame := range f.Received() {
		if frame.Kind == approver.KindApprove {
			body, err := approver.DecodeApprove(frame)
			if err != nil {
				t.Fatalf("the approve frame cannot be read: %v", err)
			}
			return body
		}
	}
	t.Fatal("the fake helper received no approve frame")
	return approver.ApproveBody{}
}

// codeOf is the code of err, or "" for nil.
func codeOf(err error) tkerr.Code {
	if err == nil {
		return ""
	}
	return tkerr.From(err).Code
}

func TestTouchIDAppliesAndRecordsTheVerifiedApproval(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusApplied || p.Results[0].HTTPStatus != 200 {
		t.Fatalf("results = %+v, want one applied result with status 200", p.Results)
	}
	if err := executor.OutcomeError(p); err != nil {
		t.Errorf("OutcomeError = %v, want nil for an applied plan", err)
	}
	state, err := c.st.State(touchIDPlanID)
	if err != nil || state.Status != plan.StatusApplied {
		t.Errorf("State = %+v, %v, want the persisted applied result", state, err)
	}
	if c.app.intents != 1 || c.app.results != 1 || len(c.app.approvals) != 2 {
		t.Fatalf("intents %d, results %d, approvals %d, want 1, 1 and 2", c.app.intents, c.app.results, len(c.app.approvals))
	}
	got := c.app.approvals[1]
	if got.Approver != "touchid" || got.Assurance != "session" || got.Principal != approver.Principal(c.fake.Keys()[0].X963) || got.PasswordAsPresence {
		t.Errorf("recorded approval = %+v, want the passcode key's touchid approval at session assurance", got)
	}
	if got.At.IsZero() {
		t.Error("the recorded approval has no time")
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the plan is not marked used after a write")
	}
	if got := c.fake.Launches(); len(got) != 1 || got[0] != approver.ModeApprove {
		t.Errorf("launches = %v, want one approve session", got)
	}
}

func TestTouchIDWritesNoSignatureFile(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	if _, err := c.apply(); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if _, err := os.Lstat(c.st.SignedPath(touchIDPlanID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the signature path was written: %v", err)
	}
	if _, ok := c.st.Intent(touchIDPlanID); ok {
		t.Error("an intent marker names an audit line: the touchid route has no child to read it")
	}
	if _, err := os.Lstat(filepath.Join(c.st.Dir, touchIDPlanID+".ran")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run marker was written: %v", err)
	}
}

func TestTouchIDIntentCarriesNoApproval(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, func(f *helpertest.Fake) { f.PasswordAsPresence = true })
	c.app.stubApp.gate.MinAssurance = map[string]string{"escalation": config.AssurancePresence}
	if _, err := c.apply(); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(c.app.intentFields) != 1 || len(c.app.resultFields) != 1 {
		t.Fatalf("intent lines %d, result lines %d, want 1 and 1", len(c.app.intentFields), len(c.app.resultFields))
	}
	for _, name := range []string{"approver", "principal", "assurance", "passwordAsPresence"} {
		if _, has := c.app.intentFields[0][name]; has {
			t.Errorf("the intent line carries %q: the helper has not been asked yet", name)
		}
	}
	result := c.app.resultFields[0]
	if result["approver"] != "touchid" || result["assurance"] != "presence" || result["passwordAsPresence"] != true {
		t.Errorf("result line = %v, want touchid at presence with passwordAsPresence", result)
	}
	if principal, _ := result["principal"].(string); !strings.HasPrefix(principal, "touchid:") {
		t.Errorf("result principal = %v, want touchid:...", result["principal"])
	}
	if c.app.intentFields[0]["plan"] != touchIDPlanID || result["plan"] != touchIDPlanID {
		t.Errorf("the lines name plans %v and %v, want %s on both", c.app.intentFields[0]["plan"], result["plan"], touchIDPlanID)
	}
}

func TestTouchIDSendsTheTiersMinimumAssurance(t *testing.T) {
	t.Run("a session tier", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Approves, nil)
		if _, err := c.apply(); err != nil {
			t.Fatalf("ApplyWith: %v", err)
		}
		if got := approveBody(t, c.fake).MinAssurance; got != config.AssuranceSession {
			t.Errorf("min_assurance = %q, want session", got)
		}
	})
	t.Run("a presence tier", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Approves, func(f *helpertest.Fake) { f.Class = approver.Biometric })
		c.app.stubApp.gate.MinAssurance = map[string]string{"escalation": config.AssurancePresence}
		if _, err := c.apply(); err != nil {
			t.Fatalf("ApplyWith: %v", err)
		}
		if got := approveBody(t, c.fake).MinAssurance; got != config.AssurancePresence {
			t.Errorf("min_assurance = %q, want presence", got)
		}
	})
}

func TestTouchIDExplainerModelledOnlyForDeviceSetTags(t *testing.T) {
	for _, c := range []struct {
		name string
		tool string
		want bool
	}{
		{"device_set_tags", "device_set_tags", true},
		{"another tool", "device_rename", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			tc := newTouchIDCaseFor(t, helpertest.Approves, nil, func(st plan.Store) { savePlanWithTool(t, st, c.tool) })
			if _, err := tc.apply(); err != nil {
				t.Fatalf("ApplyWith: %v", err)
			}
			if got := approveBody(t, tc.fake).ExplainerModelled; got != c.want {
				t.Errorf("explainer_modelled = %v, want %v", got, c.want)
			}
		})
	}
}

func TestTouchIDPasswordAsPresenceReachesTheResult(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, func(f *helpertest.Fake) { f.PasswordAsPresence = true })
	c.app.stubApp.gate.MinAssurance = map[string]string{"escalation": config.AssurancePresence}
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if plan.AppliedStatus(p) != plan.StatusApplied {
		t.Fatalf("results = %+v, want applied", p.Results)
	}
	got := c.app.approvals[1]
	if got.Approver != "touchid" || got.Assurance != config.AssurancePresence || !got.PasswordAsPresence {
		t.Errorf("recorded approval = %+v, want touchid, presence, passwordAsPresence", got)
	}
	// Without the opt-in the flag is not on the approval.
	plain := newTouchIDCase(t, helpertest.Approves, nil)
	if _, err := plain.apply(); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if plain.app.approvals[1].PasswordAsPresence {
		t.Error("an approval without the opt-in carries passwordAsPresence")
	}
}

func TestTouchIDPreconditionFailedIsAFailedResultWithTheCode(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) { return 0, "precondition_failed" }
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusFailed || p.Results[0].Detail != string(tkerr.PreconditionFailed) {
		t.Fatalf("results = %+v, want failed with precondition_failed", p.Results)
	}
	if code := codeOf(executor.OutcomeError(p)); code != tkerr.PreconditionFailed {
		t.Errorf("OutcomeError code = %q, want precondition_failed", code)
	}
	if got := c.app.approvals[1]; got.Approver != "touchid" {
		t.Errorf("the failed result was recorded with approval %+v, want the verified touchid approval", got)
	}
}

func TestTouchIDFailedStatus404IsTargetGone(t *testing.T) {
	for _, c := range []struct {
		status int
		detail tkerr.Code
	}{
		{404, tkerr.TargetGone},
		{403, tkerr.APIError},
		{0, tkerr.APIError},
	} {
		tc := newTouchIDCase(t, helpertest.Approves, nil)
		tc.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) { return c.status, "failed" }
		p, err := tc.apply()
		if err != nil {
			t.Fatalf("status %d: ApplyWith: %v", c.status, err)
		}
		if len(p.Results) != 1 || p.Results[0].Status != plan.StatusFailed || p.Results[0].Detail != string(c.detail) || p.Results[0].HTTPStatus != c.status {
			t.Errorf("status %d: results = %+v, want failed with %s", c.status, p.Results, c.detail)
		}
		if code := codeOf(executor.OutcomeError(p)); code != c.detail {
			t.Errorf("status %d: OutcomeError code = %q, want %s", c.status, code, c.detail)
		}
	}
}

func TestTouchIDOutcomeUnknownIsKept(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) { return 503, "outcome_unknown" }
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusOutcomeUnknown || p.Results[0].HTTPStatus != 503 {
		t.Fatalf("results = %+v, want outcome_unknown with status 503", p.Results)
	}
	if !strings.HasPrefix(p.Results[0].Detail, "outcome_unknown:") {
		t.Errorf("detail = %q, want it to say outcome_unknown", p.Results[0].Detail)
	}
	if code := codeOf(executor.OutcomeError(p)); code != tkerr.OutcomeUnknown {
		t.Errorf("OutcomeError code = %q, want outcome_unknown", code)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a write that may have landed")
	}
	state, err := c.st.State(touchIDPlanID)
	if err != nil || state.Status != plan.StatusOutcomeUnknown {
		t.Errorf("State = %+v, %v, want the persisted outcome_unknown", state, err)
	}
}

func TestTouchIDBadSignatureOnAnAppliedResultIsOutcomeUnknown(t *testing.T) {
	c := newTouchIDCase(t, helpertest.BadSignature, nil)
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusOutcomeUnknown {
		t.Fatalf("results = %+v, want outcome_unknown: an applied result nobody signed is not applied", p.Results)
	}
	if want := "approval_check_failed: " + string(tkerr.SignatureInvalid); p.Results[0].Detail != want {
		t.Errorf("detail = %q, want %q", p.Results[0].Detail, want)
	}
	if _, has := c.app.resultFields[0]["approver"]; has {
		t.Errorf("the result line names approver %v for a signature that did not verify", c.app.resultFields[0]["approver"])
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a write that may have landed")
	}
	if got := codeOf(executor.OutcomeError(p)); got != tkerr.OutcomeUnknown {
		t.Errorf("OutcomeError code = %q, want outcome_unknown", got)
	}
}

func TestTouchIDWrongKeysSendNoPlan(t *testing.T) {
	c := newTouchIDCase(t, helpertest.WrongKeys, nil)
	if _, err := c.apply(); err == nil {
		t.Fatal("ApplyWith accepted a helper whose keys are not the pinned ones")
	}
	select {
	case <-c.fake.Finished():
	case <-time.After(5 * time.Second):
		t.Fatal("the fake helper's session did not end")
	}
	for _, frame := range c.fake.Received() {
		if frame.Kind == approver.KindApprove {
			t.Fatal("the plan was sent to a helper whose keys are not the pinned ones")
		}
	}
}

func TestTouchIDGateRecheckFailureAfterAWriteIsOutcomeUnknown(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		if err := writeFile(gate.KillSwitchPath(c.app.state)); err != nil {
			t.Errorf("turn the kill switch on: %v", err)
		}
		return 200, "applied"
	}
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusOutcomeUnknown {
		t.Fatalf("results = %+v, want outcome_unknown: the write was made before the kill switch", p.Results)
	}
	if want := "approval_check_failed: " + string(tkerr.KillSwitch); p.Results[0].Detail != want {
		t.Errorf("detail = %q, want %q", p.Results[0].Detail, want)
	}
	if got := c.app.resultFields[0]["approver"]; got != "touchid" {
		t.Errorf("the result line names approver %v, want the verified touchid approval", got)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a write that landed")
	}
}

func TestTouchIDRefusesAnUnpinnedApprover(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.app.stubApp.gate.Approver = &config.Approver{Kind: config.KindTouchID}
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.ConfigInvalid {
		t.Fatalf("err = %v, want config_invalid", err)
	}
	if hint := tkerr.From(err).Hint; !strings.Contains(hint, "setup_writes") {
		t.Errorf("hint = %q, want it to name setup_writes", hint)
	}
	if got := c.fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none", got)
	}
	if c.st.Used(touchIDPlanID) || c.app.intents != 0 {
		t.Errorf("used %v, intents %d, want an untouched plan", c.st.Used(touchIDPlanID), c.app.intents)
	}
}

func TestTouchIDRefusesWithoutAService(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.app.svc = nil
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.UnsupportedTarget {
		t.Fatalf("a nil service: err = %v, want unsupported_target", err)
	}
	if c.st.Used(touchIDPlanID) || c.app.intents != 0 {
		t.Errorf("used %v, intents %d, want an untouched plan", c.st.Used(touchIDPlanID), c.app.intents)
	}
	// An App that does not offer a service at all is refused the same way.
	plain := newStub(t, nil)
	plain.gate.Approver = c.app.stubApp.gate.Approver
	_, err = executor.ApplyWith(context.Background(), plain, c.st, touchIDPlanID, nil)
	if code := codeOf(err); code != tkerr.UnsupportedTarget {
		t.Fatalf("an app without a service: err = %v, want unsupported_target", err)
	}
	if plain.intents != 0 || c.st.Used(touchIDPlanID) {
		t.Errorf("intents %d, used %v, want an untouched plan", plain.intents, c.st.Used(touchIDPlanID))
	}
}

func TestTouchIDRefusesALongTagPlanBeforeLaunching(t *testing.T) {
	long := "tag:" + strings.Repeat("a", 65)
	c := newTouchIDCaseFor(t, helpertest.Approves, nil, func(st plan.Store) {
		approvedPlan(t, nil, st, false, []string{"tag:a"}, []string{long})
	})
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.PlanInvalid {
		t.Fatalf("err = %v, want plan_invalid", err)
	}
	if strings.Contains(err.Error(), long) {
		t.Errorf("the message repeats the tag from the plan file: %v", err)
	}
	if got := c.fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none: the helper cannot read this plan", got)
	}
	if c.st.Used(touchIDPlanID) || c.app.intents != 0 {
		t.Errorf("used %v, intents %d, want an untouched plan", c.st.Used(touchIDPlanID), c.app.intents)
	}
}

func TestTouchIDKillSwitchStopsBeforeTheHelperIsLaunched(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	if err := writeFile(gate.KillSwitchPath(c.app.state)); err != nil {
		t.Fatal(err)
	}
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.KillSwitch {
		t.Fatalf("err = %v, want kill_switch", err)
	}
	if got := c.fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none: the helper's write cannot be taken back", got)
	}
	if c.st.Used(touchIDPlanID) || c.app.intents != 0 {
		t.Errorf("used %v, intents %d, want an untouched plan", c.st.Used(touchIDPlanID), c.app.intents)
	}
}

func TestTouchIDRecordIntentFailureReleasesTheClaim(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.app.intentErr = tkerr.New(tkerr.AuditUnavailable, "the audit log is not open", "")
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.AuditUnavailable {
		t.Fatalf("err = %v, want audit_unavailable", err)
	}
	if c.st.Used(touchIDPlanID) {
		t.Error("the claim was kept for a plan whose intent was refused")
	}
	if got := c.fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none: no intent line, no helper", got)
	}
	c.app.intentErr = nil
	p, err := c.apply()
	if err != nil || plan.AppliedStatus(p) != plan.StatusApplied {
		t.Errorf("the plan could not be applied again: %+v, %v", p.Results, err)
	}
}

func TestTouchIDClosedServiceReleasesTheClaim(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.app.svc.Close()
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.Internal {
		t.Fatalf("err = %v, want internal_error from a closed service", err)
	}
	if c.st.Used(touchIDPlanID) {
		t.Error("the claim was kept although no helper was asked")
	}
	if got := c.fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none", got)
	}
}

func TestTouchIDStopsWhenTheClaimCannotBeTaken(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whose mode denies others")
	}
	c := newTouchIDCase(t, helpertest.Approves, nil)
	if err := os.Chmod(c.st.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(c.st.Dir, 0o700) })
	if _, err := c.apply(); err == nil {
		t.Fatal("ApplyWith reported a plan it could not claim")
	}
	if c.app.intents != 0 || len(c.fake.Launches()) != 0 {
		t.Errorf("intents %d, launches %v, want neither without a claim", c.app.intents, c.fake.Launches())
	}
}

func TestTouchIDSecondApplyAfterAWriteIsPlanUsed(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	if _, err := c.apply(); err != nil {
		t.Fatalf("first ApplyWith: %v", err)
	}
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.PlanUsed {
		t.Fatalf("second ApplyWith err = %v, want plan_used", err)
	}
	if got := c.fake.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want the one of the first apply", got)
	}
	if c.app.intents != 1 {
		t.Errorf("intents = %d, want 1: a second apply writes nothing", c.app.intents)
	}
}

func TestSignedPlanKeepsTheSSHRouteEvenWithAnApprover(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	fake := helpertest.New(t, helpertest.Approves)
	a := newTouchIDStub(t, fake, cfg)
	spawned := 0
	spawn := func(ctx context.Context, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		spawned++
		return childOutput(ctx, cfg, st, touchIDPlanID, f), nil, nil
	}
	p, err := executor.ApplyWith(context.Background(), a, st, touchIDPlanID, spawn)
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if plan.AppliedStatus(p) != plan.StatusApplied || spawned != 1 {
		t.Fatalf("results = %+v, children %d, want applied by the child", p.Results, spawned)
	}
	if got := fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none: a signed plan is the SSH route's", got)
	}
	if got := a.approvals[0].Approver; got != "signature" {
		t.Errorf("the intent carries approver %q, want signature", got)
	}
}

func TestApplyWithBlocksOnTheHelper(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		<-release
		return 200, "applied"
	}
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	type applied struct {
		p   plan.Plan
		err error
	}
	done := make(chan applied, 1)
	go func() {
		p, err := c.apply()
		done <- applied{p, err}
	}()
	select {
	case <-c.fake.ApproveReceived():
	case <-time.After(5 * time.Second):
		t.Fatal("the helper never received the plan")
	}
	select {
	case got := <-done:
		t.Fatalf("ApplyWith returned %+v, %v before the helper answered", got.p.Results, got.err)
	case <-time.After(100 * time.Millisecond):
	}
	once.Do(func() { close(release) })
	select {
	case got := <-done:
		if got.err != nil || plan.AppliedStatus(got.p) != plan.StatusApplied {
			t.Errorf("ApplyWith = %+v, %v, want applied", got.p.Results, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ApplyWith did not return after the helper answered")
	}
}

// manualAfter is the After of the service in the pending test: every channel it
// makes fires only when the test fires its duration.
type manualAfter struct {
	mu      sync.Mutex
	waiting map[time.Duration][]chan time.Time
}

func (m *manualAfter) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.waiting == nil {
		m.waiting = map[time.Duration][]chan time.Time{}
	}
	m.waiting[d] = append(m.waiting[d], ch)
	return ch
}

// await waits until something waits on d.
func (m *manualAfter) await(t *testing.T, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		m.mu.Lock()
		n := len(m.waiting[d])
		m.mu.Unlock()
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("nothing waited on %v within five seconds", d)
		}
		time.Sleep(time.Millisecond)
	}
}

// fire fires every channel made for d.
func (m *manualAfter) fire(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ch := range m.waiting[d] {
		ch <- time.Now()
	}
	m.waiting[d] = nil
}

func TestApplyPendingWithReturnsErrPendingAndALaterCallWaits(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		<-release
		return 200, "applied"
	}
	after := &manualAfter{}
	svc := approval.New(approval.Options{NewLauncher: c.fake.Factory(), Timing: touchIDTiming, After: after.after})
	t.Cleanup(svc.Close)
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	c.app.svc = svc
	type applied struct {
		p   plan.Plan
		err error
	}
	call := func(out chan<- applied) {
		p, err := executor.ApplyPendingWith(context.Background(), c.app, c.st, touchIDPlanID, approval.DefaultPending, nil)
		out <- applied{p, err}
	}
	first := make(chan applied, 1)
	go call(first)
	after.await(t, approval.DefaultPending)
	after.fire(approval.DefaultPending)
	got := <-first
	if !errors.Is(got.err, approval.ErrPending) {
		t.Fatalf("first call err = %v, want approval.ErrPending", got.err)
	}
	if got.p.ID != touchIDPlanID {
		t.Errorf("first call plan = %q, want the plan, so a caller can name it", got.p.ID)
	}
	second := make(chan applied, 1)
	go call(second)
	after.await(t, approval.DefaultPending)
	once.Do(func() { close(release) })
	got = <-second
	if got.err != nil || plan.AppliedStatus(got.p) != plan.StatusApplied {
		t.Fatalf("second call = %+v, %v, want the applied result of the session the first call started", got.p.Results, got.err)
	}
	if n := len(c.fake.Launches()); n != 1 {
		t.Errorf("launches = %d, want 1: a later call waits, it does not ask again", n)
	}
	if c.app.intents != 1 {
		t.Errorf("intents = %d, want 1", c.app.intents)
	}
}
