//go:build !windows

package executor_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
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
	savePlanFor(t, st, tool, time.Hour)
}

// savePlanFor saves an unsigned one-step plan whose step runs tool and that expires
// lifetime from now.
func savePlanFor(t *testing.T, st plan.Store, tool string, lifetime time.Duration) {
	t.Helper()
	now := time.Now().UTC()
	p := plan.Plan{
		Version: plan.Version, ID: touchIDPlanID, Context: "p", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(lifetime), EffectiveTier: "escalation", Flags: []string{},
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

func TestTouchIDSignedFailedWith4xxIsAFinishedFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		code       tkerr.Code
		killSwitch bool
	}{
		{"status 404", 404, tkerr.TargetGone, false},
		{"status 403", 403, tkerr.APIError, false},
		{"status 400", 400, tkerr.APIError, false},
		{"status 404 with the kill switch turned during the approval", 404, tkerr.TargetGone, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTouchIDCase(t, helpertest.Approves, nil)
			c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
				if tc.killSwitch {
					if err := writeFile(gate.KillSwitchPath(c.app.state)); err != nil {
						t.Errorf("turn the kill switch on: %v", err)
					}
				}
				return tc.status, "failed"
			}
			p, err := c.apply()
			if err != nil {
				t.Fatalf("ApplyWith: %v", err)
			}
			if len(p.Results) != 1 || p.Results[0].Status != plan.StatusFailed ||
				p.Results[0].HTTPStatus != tc.status || p.Results[0].Detail != string(tc.code) {
				t.Fatalf("results = %+v, want one failed result with status %d and detail %s", p.Results, tc.status, tc.code)
			}
			if code := codeOf(executor.OutcomeError(p)); code != tc.code {
				t.Errorf("OutcomeError code = %q, want %s", code, tc.code)
			}
			if !c.st.Used(touchIDPlanID) {
				t.Error("the claim was released: the person approved the plan and the API refused it, so the plan is finished")
			}
			state, stateErr := c.st.State(touchIDPlanID)
			if stateErr != nil || state.Status != plan.StatusFailed {
				t.Errorf("State = %+v, %v, want the saved failed result", state, stateErr)
			}
			if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusFailed || c.app.recorded[0].HTTPStatus != tc.status {
				t.Errorf("recorded results = %+v, want one failed line with status %d", c.app.recorded, tc.status)
			}
			if got := c.app.resultFields[0]["approver"]; got != "touchid" {
				t.Errorf("the result line names approver %v, want the verified touchid approval", got)
			}
			if _, err := c.apply(); codeOf(err) != tkerr.PlanUsed {
				t.Errorf("apply again = %v, want plan_used", err)
			}
		})
	}
}

// signedByAnotherKey is a DER ECDSA signature over a message that is not the plan's,
// made by a key the helper never pinned: well formed, and it verifies under no pinned key.
func signedByAnotherKey(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("not the plan"))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestTouchIDFailedWithSignatureIsOutcomeUnknown(t *testing.T) {
	passcode := approver.Passcode
	for _, tc := range []struct {
		name   string
		status int
		result func(t *testing.T) *approver.ResultBody
	}{
		{"a status of 0", 0, nil},
		{"a status of 500", 500, nil},
		{"a status of 503", 503, nil},
		{"a signature that does not verify", 404, func(t *testing.T) *approver.ResultBody {
			return &approver.ResultBody{Outcome: "failed", Status: 404, KeyClass: &passcode, Signature: signedByAnotherKey(t)}
		}},
		{"a key class and no signature", 404, func(*testing.T) *approver.ResultBody {
			return &approver.ResultBody{Outcome: "failed", Status: 404, KeyClass: &passcode}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTouchIDCase(t, helpertest.Approves, nil)
			c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) { return tc.status, "failed" }
			if tc.result != nil {
				useService(t, c, func(string, string) approver.Launcher {
					return scriptedLauncher{t: t, script: answerScript(c.fake.Keys(), *tc.result(t))}
				}, touchIDTiming)
			}
			p, err := c.apply()
			if err != nil {
				t.Fatalf("ApplyWith: %v", err)
			}
			if len(p.Results) != 1 || p.Results[0].Status != plan.StatusOutcomeUnknown || p.Results[0].HTTPStatus != tc.status {
				t.Fatalf("results = %+v, want one outcome_unknown result with status %d: only a verified 4xx is a refused write", p.Results, tc.status)
			}
			if code := codeOf(executor.OutcomeError(p)); code != tkerr.OutcomeUnknown {
				t.Errorf("OutcomeError code = %q, want outcome_unknown", code)
			}
			if !c.st.Used(touchIDPlanID) {
				t.Error("the claim was released for a failed result that may have been a write")
			}
			state, stateErr := c.st.State(touchIDPlanID)
			if stateErr != nil || state.Status != plan.StatusOutcomeUnknown {
				t.Errorf("State = %+v, %v, want the saved outcome_unknown", state, stateErr)
			}
		})
	}
}

func TestTouchIDFailedWithoutSignatureReleasesTheClaim(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   tkerr.Code
	}{
		{404, tkerr.TargetGone},
		{400, tkerr.APIError},
		{0, tkerr.APIError},
	} {
		t.Run("status "+strconv.Itoa(tc.status), func(t *testing.T) {
			c := newTouchIDCase(t, helpertest.Approves, nil)
			useService(t, c, func(string, string) approver.Launcher {
				return scriptedLauncher{t: t, script: answerScript(c.fake.Keys(), approver.ResultBody{Outcome: "failed", Status: tc.status})}
			}, touchIDTiming)
			p, err := c.apply()
			if code := codeOf(err); code != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
			if len(p.Results) != 0 {
				t.Errorf("results = %+v, want none: nothing was written", p.Results)
			}
			if c.st.Used(touchIDPlanID) {
				t.Error("the claim was kept for a plan the helper failed before it wrote anything")
			}
			if c.st.Denied(touchIDPlanID) {
				t.Error("the plan is marked denied, and no person denied it")
			}
			if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusFailed ||
				c.app.recorded[0].HTTPStatus != tc.status || c.app.recorded[0].Detail != string(tc.code) {
				t.Errorf("recorded results = %+v, want one failed line with status %d and detail %s", c.app.recorded, tc.status, tc.code)
			}
			if _, has := c.app.resultFields[0]["approver"]; has {
				t.Errorf("the line names approver %v: no signature came with it", c.app.resultFields[0]["approver"])
			}
			requireNoResultFile(t, c.st)
			if state, stateErr := c.st.State(touchIDPlanID); stateErr != nil || state.Status != plan.StatusPending {
				t.Errorf("State = %+v, %v, want pending", state, stateErr)
			}
			useService(t, c, c.fake.Factory(), touchIDTiming)
			again, err := c.apply()
			if err != nil || plan.AppliedStatus(again) != plan.StatusApplied {
				t.Fatalf("apply again = %+v, %v, want applied", again.Results, err)
			}
		})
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
	c.app.stubApp.gate.MinAssurance = map[string]string{"escalation": config.AssurancePresence}
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusOutcomeUnknown {
		t.Fatalf("results = %+v, want outcome_unknown: a passcode approval does not meet a presence tier", p.Results)
	}
	if want := "approval_check_failed: " + string(tkerr.ApprovalDenied); p.Results[0].Detail != want {
		t.Errorf("detail = %q, want %q", p.Results[0].Detail, want)
	}
	if got := c.app.resultFields[0]["approver"]; got != "touchid" {
		t.Errorf("the result line names approver %v, want the verified touchid approval", got)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a write that landed")
	}
}

func TestTouchIDKillSwitchFlippedDuringThePopupStillRecordsTheWrite(t *testing.T) {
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
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusApplied || p.Results[0].HTTPStatus != 200 {
		t.Fatalf("results = %+v, want applied: the write landed before the kill switch was looked at again", p.Results)
	}
	if err := executor.OutcomeError(p); err != nil {
		t.Errorf("OutcomeError = %v, want nil for an applied plan", err)
	}
	if got := c.app.resultFields[0]["approver"]; got != "touchid" {
		t.Errorf("the result line names approver %v, want the verified touchid approval", got)
	}
	if state, stateErr := c.st.State(touchIDPlanID); stateErr != nil || state.Status != plan.StatusApplied {
		t.Errorf("State = %+v, %v, want the persisted applied result", state, stateErr)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a write that landed")
	}
}

func TestTouchIDWriteDuringThePopupIsAppliedEvenIfThePlanExpiredMeanwhile(t *testing.T) {
	c := newTouchIDCaseFor(t, helpertest.Approves, nil, func(st plan.Store) { savePlanFor(t, st, "device_set_tags", time.Second) })
	saved, err := c.st.Load(touchIDPlanID)
	if err != nil {
		t.Fatal(err)
	}
	c.fake.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		time.Sleep(time.Until(saved.Expires) + 50*time.Millisecond)
		return 200, "applied"
	}
	p, err := c.apply()
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if !time.Now().After(saved.Expires) {
		t.Fatal("the plan had not expired when the helper answered, so the test shows nothing")
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusApplied {
		t.Fatalf("results = %+v, want applied: the plan was live when the helper was launched", p.Results)
	}
	if err := executor.OutcomeError(p); err != nil {
		t.Errorf("OutcomeError = %v, want nil for an applied plan", err)
	}
	if state, stateErr := c.st.State(touchIDPlanID); stateErr != nil || state.Status != plan.StatusApplied {
		t.Errorf("State = %+v, %v, want the persisted applied result", state, stateErr)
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

// intentHook is the stub with a function that runs once the intent line is recorded,
// so a test can change the plans directory after the claim was taken.
type intentHook struct {
	*touchIDStub
	after func()
}

func (h intentHook) RecordIntent(p plan.Plan, a plan.Approval) (plan.IntentRecord, error) {
	record, err := h.touchIDStub.RecordIntent(p, a)
	h.after()
	return record, err
}

// scriptedLauncher starts a helper that is a function on its end of a loopback pair,
// for the answers the fake helper has no script for.
type scriptedLauncher struct {
	t      *testing.T
	script func(conn net.Conn)
}

func (l scriptedLauncher) Start(context.Context, approver.Mode) (*approver.Process, error) {
	goEnd, helperEnd := helpertest.Pair(l.t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.script(helperEnd)
	}()
	kill := func() { _ = helperEnd.Close() }
	wait := func() (int, error) {
		<-done
		return 0, nil
	}
	return approver.NewProcess(goEnd, 4242, kill, wait), nil
}

// failedLauncher is a launcher that cannot start the helper.
type failedLauncher struct{ err error }

func (l failedLauncher) Start(context.Context, approver.Mode) (*approver.Process, error) {
	return nil, l.err
}

// finish ends the helper's side the way the fake does: a graceful close, so a reset
// cannot discard the result already written.
func finish(conn net.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = io.Copy(io.Discard, conn)
	_ = conn.Close()
}

// writeBody sends one frame whose body is body's canonical JSON.
func writeBody(conn net.Conn, kind approver.Kind, body any) error {
	raw, err := plan.Canonical(body)
	if err != nil {
		return err
	}
	return approver.WriteFrame(conn, approver.Frame{Kind: kind, Body: raw})
}

// helperBoundScript is a helper that greets, sends keys, reads the plan and answers
// a bare not_run on its own: no signature, no key class, and Go has sent no cancel.
// It is what the real helper does when its own bound runs out.
func helperBoundScript(keys []approver.PinnedKey) func(net.Conn) {
	return answerScript(keys, approver.ResultBody{Outcome: "not_run"})
}

// answerScript is a helper that greets, sends keys, reads the plan and answers with
// result exactly as it is: no signature and no key class unless result carries them.
func answerScript(keys []approver.PinnedKey, result approver.ResultBody) func(net.Conn) {
	return func(conn net.Conn) {
		defer finish(conn)
		if _, err := approver.ReadFrame(conn); err != nil {
			return
		}
		hello, err := approver.NewHello()
		if err != nil || approver.WriteFrame(conn, hello) != nil {
			return
		}
		bodies := make([]approver.PublicKeyBody, len(keys))
		for i, k := range keys {
			bodies[i] = approver.PublicKeyBody(k)
		}
		if writeBody(conn, approver.KindPublicKeys, bodies) != nil {
			return
		}
		if _, err := approver.ReadFrame(conn); err != nil {
			return
		}
		_ = writeBody(conn, approver.KindResult, result)
	}
}

// earlyResultScript is a helper that greets and then answers with result where Go
// expects its keys, so the answer comes before the plan was sent.
func earlyResultScript(result approver.ResultBody) func(net.Conn) {
	return func(conn net.Conn) {
		defer finish(conn)
		if _, err := approver.ReadFrame(conn); err != nil {
			return
		}
		hello, err := approver.NewHello()
		if err != nil || approver.WriteFrame(conn, hello) != nil {
			return
		}
		_ = writeBody(conn, approver.KindResult, result)
	}
}

// useService gives the case a service over launcher with the given timing, closed
// when the test ends.
func useService(t *testing.T, c touchIDCase, launcher approver.LauncherFactory, timing approver.Timing) {
	t.Helper()
	svc := approval.New(approval.Options{NewLauncher: launcher, Timing: timing})
	t.Cleanup(svc.Close)
	c.app.svc = svc
}

// requireNoResultFile fails the test when the plan has a result, in the store or as a
// file: a no-write outcome saves none.
func requireNoResultFile(t *testing.T, st plan.Store) {
	t.Helper()
	if results, err := st.LoadResult(touchIDPlanID); err == nil {
		t.Errorf("the plan has the result %+v, want none", results)
	}
	if _, err := os.Lstat(filepath.Join(st.Dir, touchIDPlanID+".result.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a result file exists: %v", err)
	}
}

// requireReleased checks what every no-write outcome except a deny leaves: the error's
// code, the claim released, one not_run audit line, no result file, no denial, and the
// plan pending again.
func requireReleased(t *testing.T, c touchIDCase, err error, want tkerr.Code) {
	t.Helper()
	if code := codeOf(err); code != want {
		t.Fatalf("err = %v, want %s", err, want)
	}
	if c.st.Used(touchIDPlanID) {
		t.Error("the claim was kept for a plan nothing was written for")
	}
	if c.st.Denied(touchIDPlanID) {
		t.Error("the plan is marked denied, and no person denied it")
	}
	if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusNotRun {
		t.Errorf("recorded results = %+v, want one not_run line", c.app.recorded)
	}
	requireNoResultFile(t, c.st)
	if state, stateErr := c.st.State(touchIDPlanID); stateErr != nil || state.Status != plan.StatusPending {
		t.Errorf("State = %+v, %v, want pending", state, stateErr)
	}
}

func TestTouchIDDeniedMarksThePlanDeniedAndAuditsDenied(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Denies, nil)
	p, err := c.apply()
	if code := codeOf(err); code != tkerr.ApprovalDenied {
		t.Fatalf("err = %v, want approval_denied", err)
	}
	if len(p.Results) != 0 {
		t.Errorf("results = %+v, want none: a deny is not a result", p.Results)
	}
	if !c.st.Denied(touchIDPlanID) {
		t.Fatal("the plan is not marked denied")
	}
	marker := filepath.Join(c.st.Dir, touchIDPlanID+".denied")
	if info, statErr := os.Lstat(marker); statErr != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the marker at %s: %v, %v, want a 0600 file", marker, info, statErr)
	}
	if c.st.Used(touchIDPlanID) {
		t.Error("the claim was kept after a deny: the marker, not the claim, refuses the plan")
	}
	if state, stateErr := c.st.State(touchIDPlanID); stateErr != nil || state.Status != plan.StatusDenied {
		t.Errorf("State = %+v, %v, want denied", state, stateErr)
	}
	if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusDenied {
		t.Errorf("recorded results = %+v, want one denied line", c.app.recorded)
	}
	if _, has := c.app.resultFields[0]["approver"]; has {
		t.Errorf("the denied line names approver %v: nobody approved", c.app.resultFields[0]["approver"])
	}
	requireNoResultFile(t, c.st)
}

func TestTouchIDDeniedMarkerFailureKeepsTheClaim(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whose mode denies others")
	}
	c := newTouchIDCase(t, helpertest.Denies, nil)
	t.Cleanup(func() { _ = os.Chmod(c.st.Dir, 0o700) })
	hooked := intentHook{touchIDStub: c.app, after: func() {
		if err := os.Chmod(c.st.Dir, 0o500); err != nil {
			t.Errorf("make the plans directory read-only: %v", err)
		}
	}}
	_, err := executor.ApplyWith(context.Background(), hooked, c.st, touchIDPlanID, nil)
	if code := codeOf(err); code != tkerr.ApprovalDenied {
		t.Fatalf("err = %v, want approval_denied", err)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released although the denial could not be written: the plan could be applied again")
	}
	if c.st.Denied(touchIDPlanID) {
		t.Error("a marker exists although the directory was read-only")
	}
	if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusDenied {
		t.Errorf("recorded results = %+v, want one denied line", c.app.recorded)
	}
	if err := os.Chmod(c.st.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = c.apply()
	if code := codeOf(err); code != tkerr.PlanUsed {
		t.Errorf("apply again = %v, want plan_used from the claim that was kept", err)
	}
	if got := c.fake.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want the one of the denied apply", got)
	}
}

func TestTouchIDDeniedPlanIsRefusedOnApplyAgainWithoutLaunching(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Denies, nil)
	if _, err := c.apply(); codeOf(err) != tkerr.ApprovalDenied {
		t.Fatalf("first apply err = %v, want approval_denied", err)
	}
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.ApprovalDenied {
		t.Fatalf("second apply err = %v, want approval_denied", err)
	}
	// A process that has never seen the session still refuses: the marker is a file.
	restarted := newTouchIDStub(t, c.fake, nil)
	_, err = executor.ApplyWith(context.Background(), restarted, c.st, touchIDPlanID, nil)
	if code := codeOf(err); code != tkerr.ApprovalDenied {
		t.Fatalf("apply after a restart err = %v, want approval_denied", err)
	}
	if got := c.fake.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want the one of the denied apply", got)
	}
	if c.app.intents != 1 || restarted.intents != 0 {
		t.Errorf("intents %d and %d, want 1 and 0: a denied plan records nothing again", c.app.intents, restarted.intents)
	}
}

func TestTouchIDRefusedNamesTheRefusal(t *testing.T) {
	for _, tc := range []struct {
		refusal   string
		retry     int
		code      tkerr.Code
		message   string
		wantRetry int
	}{
		{"rate_limited", 42, tkerr.WriteLimitExceeded, "ten minutes", 42},
		{"suppressed_after_deny", 600, tkerr.WriteLimitExceeded, "someone denied a change a moment ago", 600},
		{"precondition_drift", 0, tkerr.PreconditionFailed, "tags changed", 0},
	} {
		t.Run(tc.refusal, func(t *testing.T) {
			c := newTouchIDCase(t, helpertest.RefusesApprove, func(f *helpertest.Fake) {
				f.Refusal, f.RetryAfter = tc.refusal, tc.retry
			})
			_, err := c.apply()
			requireReleased(t, c, err, tc.code)
			e := tkerr.From(err)
			if !strings.Contains(e.Message, tc.message) {
				t.Errorf("message = %q, want it to say %q", e.Message, tc.message)
			}
			if e.RetryAfterSeconds != tc.wantRetry {
				t.Errorf("retry after = %d s, want %d", e.RetryAfterSeconds, tc.wantRetry)
			}
		})
	}
}

func TestTouchIDBusyHelperIsAPlainError(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Busy, nil)
	p, err := c.apply()
	requireReleased(t, c, err, tkerr.WriteLimitExceeded)
	if !strings.Contains(tkerr.From(err).Message, "another approval window") {
		t.Errorf("message = %q, want it to say another window is open", tkerr.From(err).Message)
	}
	if len(p.Results) != 0 {
		t.Errorf("results = %+v, want none: a busy helper is an error, not a result", p.Results)
	}
}

func TestTouchIDCancelledSessionLeavesThePlanPending(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Holds, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type applied struct {
		p   plan.Plan
		err error
	}
	done := make(chan applied, 1)
	go func() {
		p, err := executor.ApplyWith(ctx, c.app, c.st, touchIDPlanID, nil)
		done <- applied{p, err}
	}()
	select {
	case <-c.fake.ApproveReceived():
	case <-time.After(5 * time.Second):
		t.Fatal("the helper never received the plan")
	}
	cancel()
	var got applied
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ApplyWith did not return after its context ended")
	}
	requireReleased(t, c, got.err, tkerr.ApprovalDenied)
	if !strings.Contains(tkerr.From(got.err).Message, "cancelled before anyone answered") {
		t.Errorf("message = %q, want a cancel and not a deny", tkerr.From(got.err).Message)
	}
	cancels := 0
	for _, frame := range c.fake.Received() {
		if frame.Kind == approver.KindCancel {
			cancels++
		}
	}
	if cancels != 1 {
		t.Errorf("the helper received %d cancel frames, want 1", cancels)
	}
}

func TestTouchIDHelperBoundIsApprovalTimeout(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	useService(t, c, func(string, string) approver.Launcher {
		return scriptedLauncher{t: t, script: helperBoundScript(c.fake.Keys())}
	}, touchIDTiming)
	_, err := c.apply()
	requireReleased(t, c, err, tkerr.ApprovalTimeout)
}

func TestTouchIDApprovedNotRunIsUpstreamUnavailable(t *testing.T) {
	c := newTouchIDCase(t, helpertest.ApprovedNotRun, nil)
	p, err := c.apply()
	requireReleased(t, c, err, tkerr.UpstreamUnavailable)
	if !strings.Contains(tkerr.From(err).Message, "nothing was written") {
		t.Errorf("message = %q, want it to say nothing was written", tkerr.From(err).Message)
	}
	if len(p.Results) != 0 {
		t.Errorf("results = %+v, want none", p.Results)
	}
}

func TestTouchIDChannelFailureBeforeTheApproveFrameReleasesTheClaim(t *testing.T) {
	quick := approver.Timing{Hello: 100 * time.Millisecond, ResultBound: 30 * time.Second, CancelWait: 5 * time.Second}
	t.Run("a helper that never answers hello", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Silent, nil)
		useService(t, c, c.fake.Factory(), quick)
		_, err := c.apply()
		requireReleased(t, c, err, tkerr.ApprovalDenied)
	})
	t.Run("keys that are not the pinned ones", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.WrongKeys, nil)
		_, err := c.apply()
		requireReleased(t, c, err, tkerr.ApprovalDenied)
		select {
		case <-c.fake.Finished():
		case <-time.After(5 * time.Second):
			t.Fatal("the fake helper's session did not end")
		}
		for _, frame := range c.fake.Received() {
			if frame.Kind == approver.KindApprove {
				t.Error("the plan was sent to a helper whose keys are not the pinned ones")
			}
		}
	})
	t.Run("a helper that cannot be started", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Approves, nil)
		launchErr := tkerr.New(tkerr.ConfigInvalid, "the helper is not where the configuration says", "")
		useService(t, c, func(string, string) approver.Launcher { return failedLauncher{err: launchErr} }, touchIDTiming)
		_, err := c.apply()
		requireReleased(t, c, err, tkerr.ConfigInvalid)
	})
}

func TestTouchIDClosedServiceAuditsNotRun(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	c.app.svc.Close()
	_, err := c.apply()
	if code := codeOf(err); code != tkerr.Internal {
		t.Fatalf("err = %v, want internal_error from a closed service", err)
	}
	if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusNotRun {
		t.Errorf("recorded results = %+v, want the not_run line that pairs the intent", c.app.recorded)
	}
	if c.st.Used(touchIDPlanID) {
		t.Error("the claim was kept although no helper was asked")
	}
}

func TestTouchIDChannelFailureAfterTheApproveFrameIsOutcomeUnknown(t *testing.T) {
	c := newTouchIDCase(t, helpertest.ClosesAfterApprove, nil)
	p, err := c.apply()
	if code := codeOf(err); code != tkerr.OutcomeUnknown {
		t.Fatalf("err = %v, want outcome_unknown", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusOutcomeUnknown {
		t.Errorf("results = %+v, want one outcome_unknown result: the helper may have written", p.Results)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a plan the helper may have written")
	}
	state, stateErr := c.st.State(touchIDPlanID)
	if stateErr != nil || state.Status != plan.StatusOutcomeUnknown {
		t.Errorf("State = %+v, %v, want the saved outcome_unknown", state, stateErr)
	}
	if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusOutcomeUnknown {
		t.Errorf("recorded results = %+v, want one outcome_unknown line", c.app.recorded)
	}
	if _, has := c.app.resultFields[0]["approver"]; has {
		t.Errorf("the line names approver %v: no signature was checked", c.app.resultFields[0]["approver"])
	}
}

func TestTouchIDGoSideTimeoutKeepsTheClaim(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Holds, nil)
	useService(t, c, c.fake.Factory(), approver.Timing{Hello: 5 * time.Second, ResultBound: 150 * time.Millisecond, CancelWait: 5 * time.Second})
	p, err := c.apply()
	if code := codeOf(err); code != tkerr.OutcomeUnknown {
		t.Fatalf("err = %v, want outcome_unknown: Go stopped waiting, and the helper may still write", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != plan.StatusOutcomeUnknown {
		t.Errorf("results = %+v, want one outcome_unknown result", p.Results)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a plan the helper may have written")
	}
	if state, stateErr := c.st.State(touchIDPlanID); stateErr != nil || state.Status != plan.StatusOutcomeUnknown {
		t.Errorf("State = %+v, %v, want the saved outcome_unknown", state, stateErr)
	}
}

func TestTouchIDUnansweredCancelAfterSendIsOutcomeUnknown(t *testing.T) {
	c := newTouchIDCase(t, helpertest.IgnoresCancel, nil)
	useService(t, c, c.fake.Factory(), approver.Timing{Hello: 5 * time.Second, ResultBound: 30 * time.Second, CancelWait: 150 * time.Millisecond})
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
	session, ok := c.app.svc.LookupApprove(touchIDPlanID)
	if !ok {
		t.Fatal("the service has no session for the plan")
	}
	session.Cancel()
	var got applied
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ApplyWith did not return after the cancel went unanswered")
	}
	if code := codeOf(got.err); code != tkerr.OutcomeUnknown {
		t.Fatalf("err = %v, want outcome_unknown: the plan was sent, and the helper may have written while the cancel went unanswered", got.err)
	}
	if len(got.p.Results) != 1 || got.p.Results[0].Status != plan.StatusOutcomeUnknown {
		t.Errorf("results = %+v, want one outcome_unknown result", got.p.Results)
	}
	if !strings.Contains(got.p.Results[0].Detail, "cancel") {
		t.Errorf("detail = %q, want it to say the cancel went unanswered", got.p.Results[0].Detail)
	}
	if !c.st.Used(touchIDPlanID) {
		t.Error("the claim was released for a plan the helper may have written")
	}
	if c.st.Denied(touchIDPlanID) {
		t.Error("the plan is marked denied, and no person denied it")
	}
	if state, stateErr := c.st.State(touchIDPlanID); stateErr != nil || state.Status != plan.StatusOutcomeUnknown {
		t.Errorf("State = %+v, %v, want the saved outcome_unknown", state, stateErr)
	}
	if len(c.app.recorded) != 1 || c.app.recorded[0].Status != plan.StatusOutcomeUnknown {
		t.Errorf("recorded results = %+v, want one outcome_unknown line", c.app.recorded)
	}
}

func TestTouchIDDeniedBeforeThePlanWasSentIsNotFinal(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	useService(t, c, func(string, string) approver.Launcher {
		return scriptedLauncher{t: t, script: earlyResultScript(approver.ResultBody{Outcome: "denied"})}
	}, touchIDTiming)
	_, err := c.apply()
	requireReleased(t, c, err, tkerr.Internal)
	if !strings.Contains(tkerr.From(err).Message, "answered before it saw the plan") {
		t.Errorf("message = %q, want it to say the helper answered before it saw the plan", tkerr.From(err).Message)
	}
	useService(t, c, c.fake.Factory(), touchIDTiming)
	p, err := c.apply()
	if err != nil || plan.AppliedStatus(p) != plan.StatusApplied {
		t.Fatalf("apply again = %+v, %v, want applied: nobody denied the plan", p.Results, err)
	}
}

func TestTouchIDCancelledOrRefusedPlanCanBeAppliedAgain(t *testing.T) {
	t.Run("a refusal", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.RefusesApprove, nil)
		_, err := c.apply()
		requireReleased(t, c, err, tkerr.WriteLimitExceeded)
		<-c.fake.Finished()
		c.fake.Behaviour = helpertest.Approves
		p, err := c.apply()
		if err != nil || plan.AppliedStatus(p) != plan.StatusApplied {
			t.Fatalf("apply again = %+v, %v, want applied", p.Results, err)
		}
		if got := c.fake.Launches(); len(got) != 2 {
			t.Errorf("launches = %v, want one for the refusal and one for the retry", got)
		}
	})
	t.Run("a cancel", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Holds, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := executor.ApplyWith(ctx, c.app, c.st, touchIDPlanID, nil)
			done <- err
		}()
		select {
		case <-c.fake.ApproveReceived():
		case <-time.After(5 * time.Second):
			t.Fatal("the helper never received the plan")
		}
		cancel()
		select {
		case err := <-done:
			requireReleased(t, c, err, tkerr.ApprovalDenied)
		case <-time.After(10 * time.Second):
			t.Fatal("ApplyWith did not return after its context ended")
		}
		<-c.fake.Finished()
		c.fake.Behaviour = helpertest.Approves
		p, err := c.apply()
		if err != nil || plan.AppliedStatus(p) != plan.StatusApplied {
			t.Fatalf("apply again = %+v, %v, want applied", p.Results, err)
		}
	})
	t.Run("a deny does not", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Denies, nil)
		if _, err := c.apply(); codeOf(err) != tkerr.ApprovalDenied {
			t.Fatalf("first apply err = %v, want approval_denied", err)
		}
		<-c.fake.Finished()
		c.fake.Behaviour = helpertest.Approves
		_, err := c.apply()
		if code := codeOf(err); code != tkerr.ApprovalDenied {
			t.Fatalf("apply again err = %v, want approval_denied: a deny is final", err)
		}
		if got := c.fake.Launches(); len(got) != 1 {
			t.Errorf("launches = %v, want only the denied one", got)
		}
	})
}

func TestTouchIDNoWriteOutcomesSaveNoResultFile(t *testing.T) {
	for _, b := range []helpertest.Behaviour{
		helpertest.Denies, helpertest.Busy, helpertest.NotConfigured, helpertest.RefusesApprove, helpertest.ApprovedNotRun,
	} {
		t.Run(string(b), func(t *testing.T) {
			c := newTouchIDCase(t, b, nil)
			p, err := c.apply()
			if err == nil {
				t.Fatalf("ApplyWith reported success for a %s helper", b)
			}
			if len(p.Results) != 0 {
				t.Errorf("results = %+v, want none", p.Results)
			}
			requireNoResultFile(t, c.st)
			if got := plan.AppliedStatus(p); got == plan.StatusApplied {
				t.Errorf("the plan reads %s", got)
			}
			if c.st.Used(touchIDPlanID) {
				t.Error("the claim was kept for a plan nothing was written for")
			}
			if len(c.app.recorded) != 1 || c.app.recorded[0].Status == plan.StatusApplied {
				t.Errorf("recorded results = %+v, want one line that is not applied", c.app.recorded)
			}
		})
	}
}

// gatedLauncher holds the helper's start until the gate closes, so a test can act on
// the session before the helper has said anything.
type gatedLauncher struct {
	inner approver.Launcher
	gate  <-chan struct{}
}

func (g gatedLauncher) Start(ctx context.Context, mode approver.Mode) (*approver.Process, error) {
	<-g.gate
	return g.inner.Start(ctx, mode)
}

func TestTouchIDCancelBeforeThePlanIsSentSendsNothing(t *testing.T) {
	c := newTouchIDCase(t, helpertest.Approves, nil)
	held := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(held) }) })
	useService(t, c, func(path, team string) approver.Launcher {
		return gatedLauncher{inner: c.fake.Factory()(path, team), gate: held}
	}, touchIDTiming)
	done := make(chan error, 1)
	go func() {
		_, err := c.apply()
		done <- err
	}()
	var session *approval.Session[plan.Plan]
	for deadline := time.Now().Add(5 * time.Second); session == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the service never started a session")
		}
		if s, ok := c.app.svc.LookupApprove(touchIDPlanID); ok {
			session = s
		}
	}
	session.Cancel()
	once.Do(func() { close(held) })
	select {
	case err := <-done:
		requireReleased(t, c, err, tkerr.ApprovalDenied)
		if !strings.Contains(tkerr.From(err).Message, "cancelled before anyone answered") {
			t.Errorf("message = %q, want a cancel", tkerr.From(err).Message)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ApplyWith did not return after the cancel")
	}
	for _, frame := range c.fake.Received() {
		if frame.Kind == approver.KindApprove {
			t.Error("the plan was sent after the session was cancelled")
		}
	}
}

// F1-1: the approve path asks the launcher for exactly the helper path and Team ID the
// configuration pinned, whatever the bundle on disk carries (decision D2 forbids a
// Team ID read at launch after the first setup), and a pin that has no Team ID or no
// key-set hash is refused before any launcher is made. The pinned values are not the
// ones the other tests use, so a route that blanks one, or puts a fixed one in its
// place, hands the factory a different pair.
func TestTouchIDLaunchUsesThePinnedTeamIDAndPath(t *testing.T) {
	const (
		pinnedPath = "/Applications/pinned approver.app"
		pinnedTeam = "VWXYZ67890"
	)
	pin := func(c touchIDCase, path, team, hash string) {
		c.app.stubApp.gate.Approver = &config.Approver{Kind: config.KindTouchID, HelperPath: path, TeamID: team, KeySetHash: hash}
	}
	t.Run("the pinned path and Team ID reach the launcher", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Approves, nil)
		pin(c, pinnedPath, pinnedTeam, c.fake.PinnedHash())
		if _, err := c.apply(); err != nil {
			t.Fatalf("ApplyWith: %v", err)
		}
		got := c.fake.FactoryCalls()
		if want := (helpertest.LauncherArgs{HelperPath: pinnedPath, TeamID: pinnedTeam}); len(got) != 1 || got[0] != want {
			t.Fatalf("the launcher factory was given %v, want exactly %v", got, want)
		}
	})
	t.Run("a block without a helper path asks for the default one", func(t *testing.T) {
		c := newTouchIDCase(t, helpertest.Approves, nil)
		pin(c, "", pinnedTeam, c.fake.PinnedHash())
		if _, err := c.apply(); err != nil {
			t.Fatalf("ApplyWith: %v", err)
		}
		got := c.fake.FactoryCalls()
		if want := (helpertest.LauncherArgs{HelperPath: config.DefaultHelperPath, TeamID: pinnedTeam}); len(got) != 1 || got[0] != want {
			t.Fatalf("the launcher factory was given %v, want exactly %v", got, want)
		}
	})
	for _, tc := range []struct {
		name    string
		team    string
		hashing bool
	}{
		{"a pin without a Team ID", "", true},
		{"a pin without a key-set hash", pinnedTeam, false},
	} {
		t.Run(tc.name+" is refused before any launcher is made", func(t *testing.T) {
			c := newTouchIDCase(t, helpertest.Approves, nil)
			hash := ""
			if tc.hashing {
				hash = c.fake.PinnedHash()
			}
			pin(c, pinnedPath, tc.team, hash)
			_, err := c.apply()
			if code := codeOf(err); code != tkerr.ConfigInvalid {
				t.Fatalf("err = %v, want config_invalid", err)
			}
			if got := c.fake.FactoryCalls(); len(got) != 0 {
				t.Errorf("the launcher factory was called with %v, want no call", got)
			}
			if got := c.fake.Launches(); len(got) != 0 {
				t.Errorf("launches = %v, want none", got)
			}
			if c.st.Used(touchIDPlanID) || c.app.intents != 0 {
				t.Errorf("used %v, intents %d, want an untouched plan", c.st.Used(touchIDPlanID), c.app.intents)
			}
		})
	}
}
