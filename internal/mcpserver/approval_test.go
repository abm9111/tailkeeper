//go:build !windows

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// answer is what one tool call returned to the client.
type answer struct {
	res *mcp.CallToolResult
	err error
}

// startCall calls a tool on a goroutine of its own, under a context the test can end the
// way a host ends a call it has given up on: the SDK then sends notifications/cancelled.
func startCall(cs *mcp.ClientSession, name string, args any) (context.CancelFunc, <-chan answer) {
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan answer, 1)
	go func() {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		out <- answer{res: res, err: err}
	}()
	return cancel, out
}

// answered waits for a call started by startCall to return.
func answered(t *testing.T, got <-chan answer) answer {
	t.Helper()
	select {
	case a := <-got:
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("the call did not return")
		return answer{}
	}
}

// reached waits for a fake helper's signal, or fails the test.
func reached(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// A host that ends a plan_apply call before the person answered sends notifications/cancelled;
// the helper gets a cancel frame, the popup closes, and the plan is left as it was: not
// used and still pending, so a second plan_apply opens a new window.
func TestMCPCancelledPlanApplySendsCancelAndLeavesThePlanPending(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	a, st := touchIDApp(t, f, nil)
	cs := connect(t, a, Options{Profile: "core"})
	cancel, got := startCall(cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	defer cancel()
	reached(t, "the helper to hold the plan", f.ApproveReceived())
	cancel()
	if out := answered(t, got); !errors.Is(out.err, context.Canceled) {
		t.Errorf("the cancelled call returned %v, want the client's own cancellation", out.err)
	}
	reached(t, "the helper to read the cancel frame", f.CancelReceived())
	settled(t, a, pendingPlanID)
	if st.Used(pendingPlanID) {
		t.Error("the plan is used after a cancelled call: the claim was not released")
	}
	if state, err := st.State(pendingPlanID); err != nil || state.Status != "pending" {
		t.Errorf("state after the cancel = %+v, %v, want pending", state, err)
	}
	if got := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID})); got["status"] != "pending" {
		t.Errorf("plan_status after the cancel = %v, want pending", got)
	}
	cancelAgain, again := startCall(cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	defer cancelAgain()
	deadline := time.Now().Add(10 * time.Second)
	for len(f.Launches()) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("launches = %v, want a second helper for the second plan_apply", f.Launches())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancelAgain()
	answered(t, again)
	settled(t, a, pendingPlanID)
}

// waitForWaits waits until n calls are waiting out approval.DefaultPending on clock. Each call
// that waits on a session starts one such wait, so n of them means n calls are inside Wait.
func waitForWaits(t *testing.T, clock *thirtySeconds, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for clock.asks(approval.DefaultPending) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls are waiting out the pending time, want %d", clock.asks(approval.DefaultPending), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// A second plan_apply that joins the open window and is then cancelled by its host closes
// nothing: the helper reads no cancel frame, plan_status still says approval_pending, and the
// window stays the first call's, which closes it when its own host cancels it (R3-01).
func TestMCPCancelledJoinedPlanApplyLeavesTheWindowOpen(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	clock := &thirtySeconds{hold: true}
	a, st := touchIDApp(t, f, clock)
	cs := connect(t, a, Options{Profile: "core"})
	cancelFirst, first := startCall(cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	defer cancelFirst()
	reached(t, "the helper to hold the plan", f.ApproveReceived())
	waitForWaits(t, clock, 1)
	cancelSecond, second := startCall(cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	defer cancelSecond()
	waitForWaits(t, clock, 2)
	cancelSecond()
	if out := answered(t, second); !errors.Is(out.err, context.Canceled) {
		t.Errorf("the cancelled joined call returned %v, want the client's own cancellation", out.err)
	}
	select {
	case <-f.CancelReceived():
		t.Fatal("the helper read a cancel frame for a call that only joined the window")
	case <-time.After(300 * time.Millisecond):
	}
	if got := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID})); got["status"] != "approval_pending" {
		t.Errorf("plan_status after the joined call left = %v, want approval_pending", got)
	}
	cancelFirst()
	answered(t, first)
	reached(t, "the helper to read the cancel frame of the opening call", f.CancelReceived())
	settled(t, a, pendingPlanID)
	if st.Used(pendingPlanID) {
		t.Error("the plan is used after the opening call cancelled: the claim was not released")
	}
}

// plan_apply holds the call for approval.DefaultPending and answers approval_pending; a second
// plan_apply while the window is open joins it and starts no second helper; plan_status then
// reports the outcome when the person has answered. The pending answer says that cancelling
// it closes nothing.
func TestMCPPlanApplyAnswersApprovalPendingThenPlanStatusReportsTheOutcome(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	release := make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(release) }) }
	f.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		<-release
		return 200, "applied"
	}
	clock := &thirtySeconds{}
	a, _ := touchIDApp(t, f, clock)
	t.Cleanup(letGo)
	cs := connect(t, a, Options{Profile: "core"})
	pending := structured(t, callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID}))
	if pending["status"] != "approval_pending" || pending["planId"] != pendingPlanID {
		t.Fatalf("plan_apply = %v, want approval_pending for %s", pending, pendingPlanID)
	}
	msg, _ := pending["message"].(string)
	if !strings.Contains(msg, "plan_status") || !strings.Contains(msg, "Cancelling this call does not close the window") || !strings.Contains(msg, "15 minutes") {
		t.Errorf("message = %q, want plan_status, what a cancel does not do and the helper's bound", msg)
	}
	if !clock.askedFor(approval.DefaultPending) {
		t.Errorf("the call did not wait approval.DefaultPending (%v)", approval.DefaultPending)
	}
	again := structured(t, callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID}))
	if again["status"] != "approval_pending" {
		t.Errorf("a second plan_apply while the window is open = %v, want approval_pending", again)
	}
	reached(t, "the helper to hold the plan", f.ApproveReceived())
	if got := f.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want one helper for both calls", got)
	}
	if got := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID})); got["status"] != "approval_pending" {
		t.Errorf("plan_status while the window is open = %v, want approval_pending", got)
	}
	letGo()
	settled(t, a, pendingPlanID)
	done := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID}))
	if done["status"] != "applied" {
		t.Errorf("plan_status after the person answered = %v, want applied", done)
	}
	if _, has := done["lastAttempt"]; has {
		t.Errorf("plan_status after the write carries lastAttempt: %v", done)
	}
	res := callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	if !res.IsError || errorCode(t, res) != string(tkerr.PlanUsed) {
		t.Errorf("plan_apply of an applied plan = %s, want %s", text(res, 0), tkerr.PlanUsed)
	}
}

// A person's deny is final: plan_apply answers approval_denied, plan_status says denied, and a
// second plan_apply is refused with approval_denied without a second helper.
func TestMCPPlanApplyDeniedIsApprovalDeniedAndPlanStatusSaysDenied(t *testing.T) {
	f := helpertest.New(t, helpertest.Denies)
	a, _ := touchIDApp(t, f, nil)
	cs := connect(t, a, Options{Profile: "core"})
	first := callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	if !first.IsError || errorCode(t, first) != string(tkerr.ApprovalDenied) {
		t.Fatalf("plan_apply after a deny = %s, want %s", text(first, 0), tkerr.ApprovalDenied)
	}
	if got := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID})); got["status"] != "denied" {
		t.Errorf("plan_status after a deny = %v, want denied", got)
	}
	second := callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	if !second.IsError || errorCode(t, second) != string(tkerr.ApprovalDenied) {
		t.Errorf("a second plan_apply = %s, want %s", text(second, 0), tkerr.ApprovalDenied)
	}
	if got := f.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want the one helper of the first call and none for the second", got)
	}
}

// A server that is shutting down cancels a window that is open with no call waiting on it: the
// call had already answered approval_pending, so only the shutdown hook can reach the session.
// The helper reads a cancel frame, the claim is released, and the closed service starts nothing.
func TestMCPShutdownCancelsALiveSession(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	a, st := touchIDApp(t, f, &thirtySeconds{})
	shutdown, stop := context.WithCancel(context.Background())
	defer stop()
	cs := connect(t, a, Options{Profile: "core", Shutdown: shutdown})
	got := structured(t, callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID}))
	if got["status"] != "approval_pending" {
		t.Fatalf("plan_apply = %v, want approval_pending", got)
	}
	reached(t, "the helper to hold the plan", f.ApproveReceived())
	stop()
	reached(t, "the helper to read the cancel frame", f.CancelReceived())
	settled(t, a, pendingPlanID)
	if st.Used(pendingPlanID) {
		t.Error("the plan is used after the shutdown cancelled its window: the claim was not released")
	}
	if state, err := st.State(pendingPlanID); err != nil || state.Status != "pending" {
		t.Errorf("state after the shutdown = %+v, %v, want pending for the next server", state, err)
	}
	_, err := a.ApplyPlan(context.Background(), pendingPlanID)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.Internal || !strings.Contains(e.Message, "closed") {
		t.Errorf("ApplyPlan after the shutdown = %v, want internal_error saying the service is closed", err)
	}
	if got := f.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want no helper after the shutdown", got)
	}
}

// The answers to a pending approval carry the plan's facts and nothing of the helper: not its
// path, the Team ID or the key-set hash the configuration pins, and no signature or key class.
// The members are exactly the documented ones, so a field added later is seen here.
func TestMCPApprovalPendingResultHasNoSecret(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	a, _ := touchIDApp(t, f, &thirtySeconds{})
	cs := connect(t, a, Options{Profile: "core"})
	apply := callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	status := callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID})
	members := func(res *mcp.CallToolResult) []string {
		m := structured(t, res)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		return keys
	}
	if got, want := members(apply), []string{"message", "planId", "results", "status"}; !slices.Equal(got, want) {
		t.Errorf("plan_apply members = %v, want %v", got, want)
	}
	if got, want := members(status), []string{"digest", "effectiveTier", "expires", "planId", "status", "summary"}; !slices.Equal(got, want) {
		t.Errorf("plan_status members = %v, want %v", got, want)
	}
	hash := f.PinnedHash()
	for name, res := range map[string]*mcp.CallToolResult{"plan_apply": apply, "plan_status": status} {
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{pendingTeam, hash, strings.TrimPrefix(hash, "sha256:"), config.DefaultHelperPath, apitest.ClientSecret, "signature", "keyClass"} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s carries %q: %s", name, secret, raw)
			}
		}
	}
	reached(t, "the helper to hold the plan", f.ApproveReceived())
	if got := f.Launches(); !slices.Equal(got, []approver.Mode{approver.ModeApprove}) {
		t.Errorf("launches = %v, want one approve", got)
	}
}
