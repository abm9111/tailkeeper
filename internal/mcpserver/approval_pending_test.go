//go:build !windows

package mcpserver

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/platform"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// pendingPlanID is the plan touchIDApp saves, and pendingTeam the made-up Team ID of its
// approver block. The fake helper ignores the Team ID.
const (
	pendingPlanID = "0123456789ab"
	pendingTeam   = "ABCDE12345"
)

// pendingTiming gives every wait of a session room on a loaded machine.
var pendingTiming = approver.Timing{Hello: 5 * time.Second, ResultBound: 30 * time.Second, CancelWait: 5 * time.Second}

// thirtySeconds is the After of an approval service whose pending wait ends at once, so a
// test sees what a call that waited that long sees, without waiting. It records every
// duration it was asked for; every other wait is real.
type thirtySeconds struct {
	mu    sync.Mutex
	asked []time.Duration
	// hold makes the pending wait last, as the real one does: the ask is recorded and
	// the wait is not fired.
	hold bool
}

func (c *thirtySeconds) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.asked = append(c.asked, d)
	c.mu.Unlock()
	if d == approval.DefaultPending && !c.hold {
		fired := make(chan time.Time, 1)
		fired <- time.Now()
		return fired
	}
	return time.After(d)
}

// asks counts the waits of exactly d that were started.
func (c *thirtySeconds) asks(d time.Duration) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, a := range c.asked {
		if a == d {
			n++
		}
	}
	return n
}

// askedFor reports whether a wait of exactly d was started.
func (c *thirtySeconds) askedFor(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, a := range c.asked {
		if a == d {
			return true
		}
	}
	return false
}

// touchIDApp is an App whose gate names the fake helper f and whose only write route is
// that helper: an approval service over the fake, one unsigned plan in the store, and the
// surface's wiring (ApplyPlan, ApprovalStatus) that app.Build makes. The service is closed
// when the test ends.
func touchIDApp(t *testing.T, f *helpertest.Fake, clock *thirtySeconds) (*app.App, plan.Store) {
	t.Helper()
	a := newApp(t, nil)
	state := t.TempDir()
	plansDir := filepath.Join(state, "plans")
	a.Loaded = &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"test": {
				TailnetID:   apitest.Tailnet,
				Credentials: config.Credentials{Read: config.Provider{Provider: "env"}},
			}},
			Gate: config.Gate{PlansDir: plansDir, Approver: &config.Approver{
				Kind: config.KindTouchID, TeamID: pendingTeam, KeySetHash: f.PinnedHash(),
			}},
		},
		Dirs: config.Dirs{State: state, Logs: state},
	}
	o := approval.Options{NewLauncher: f.Factory(), Timing: pendingTiming}
	if clock != nil {
		o.After = clock.after
	}
	a.Approval = approval.New(o)
	t.Cleanup(a.Approval.Close)
	a.Env.Config, a.Env.Context, a.Env.Tailnet = a.Loaded, "test", apitest.Tailnet
	a.Env.ApplyPlan, a.Env.ApprovalStatus, a.Env.TouchID = a.ApplyPlan, a.ApprovalStatusOf, true

	st := plan.Store{Dir: plansDir}
	now := time.Now().UTC()
	p := plan.Plan{
		Version: plan.Version, ID: pendingPlanID, Context: "test", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "mcp", Client: "test-client"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:b"]}`),
			Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
			PreImage:     json.RawMessage(`["tag:a"]`), Undo: "restore_pre_image", Summary: "Set tags",
			Operations: []string{"POST /api/v2/device/nAAAA11CNTRL/tags"},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	return a, st
}

// structured is the structured content of a successful result.
func structured(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	if res.IsError {
		t.Fatalf("the call failed: %s", text(res, 0))
	}
	m, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("the result is not structured: %s", text(res, 0))
	}
	return m
}

// settled waits for the session of plan id to end.
func settled(t *testing.T, a *app.App, id string) {
	t.Helper()
	live, ok := a.Approval.LookupApprove(id)
	if !ok {
		t.Fatalf("the service does not know a session for plan %s", id)
	}
	select {
	case <-live.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("the session for plan %s did not end", id)
	}
}

// plan_apply holds the call for approval.DefaultPending and then answers approval_pending
// with the plan, no results and the sentence that sends the agent to plan_status.
func TestApplyPlanOverMCPReturnsApprovalPendingAfterThirtySeconds(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	clock := &thirtySeconds{}
	a, _ := touchIDApp(t, f, clock)
	cs := connect(t, a, Options{Profile: "core"})
	got := structured(t, callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID}))
	if got["status"] != "approval_pending" || got["planId"] != pendingPlanID {
		t.Fatalf("plan_apply = %v, want approval_pending for %s", got, pendingPlanID)
	}
	if results, ok := got["results"].([]any); !ok || len(results) != 0 {
		t.Errorf("results = %v, want an empty list", got["results"])
	}
	if msg, _ := got["message"].(string); !strings.Contains(msg, "plan_status") {
		t.Errorf("message = %q, want it to send the agent to plan_status", msg)
	}
	if !clock.askedFor(approval.DefaultPending) {
		t.Errorf("the call did not wait approval.DefaultPending (%v) before it answered", approval.DefaultPending)
	}
	if st := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID})); st["status"] != "approval_pending" {
		t.Errorf("plan_status while the window is open = %v, want approval_pending", st)
	}
}

// plan_status says approval_pending, with the plan's facts, while the helper is working, and
// the outcome when it is done. The write hook holds the helper until the test lets it go.
func TestPlanStatusReportsApprovalPendingThenTheOutcome(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	release := make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(release) }) }
	f.Write = func(context.Context, helpertest.PlanFacts) (int, string) {
		<-release
		return 200, "applied"
	}
	a, _ := touchIDApp(t, f, &thirtySeconds{})
	t.Cleanup(letGo)
	cs := connect(t, a, Options{Profile: "core"})
	pending := structured(t, callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID}))
	if pending["status"] != "approval_pending" {
		t.Fatalf("plan_apply = %v, want approval_pending", pending)
	}
	got := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID}))
	if got["status"] != "approval_pending" || got["effectiveTier"] != "escalation" || got["summary"] != "Set tags" {
		t.Errorf("plan_status while the helper works = %v, want approval_pending with the plan's tier and summary", got)
	}
	letGo()
	settled(t, a, pendingPlanID)
	done := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID}))
	if done["status"] != "applied" {
		t.Errorf("plan_status after the write = %v, want applied", done)
	}
	if _, has := done["lastAttempt"]; has {
		t.Errorf("plan_status after the write carries lastAttempt: %v", done)
	}
}

// A person's deny is final: plan_apply on the plan is approval_denied and starts no helper,
// and plan_status says denied.
func TestPlanApplyOfADeniedPlanIsApprovalDenied(t *testing.T) {
	f := helpertest.New(t, helpertest.Approves)
	a, st := touchIDApp(t, f, nil)
	if err := st.MarkDenied(pendingPlanID); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, a, Options{Profile: "core"})
	res := callTool(t, cs, "plan_apply", map[string]any{"planId": pendingPlanID})
	if !res.IsError || errorCode(t, res) != "approval_denied" {
		t.Fatalf("plan_apply of a denied plan = %s, want approval_denied", text(res, 0))
	}
	if got := f.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none for a denied plan", got)
	}
	if got := structured(t, callTool(t, cs, "plan_status", map[string]any{"planId": pendingPlanID})); got["status"] != "denied" {
		t.Errorf("plan_status = %v, want denied", got)
	}
}

// listed returns the tools a profile of a's server advertises, by name.
func listed(t *testing.T, a *app.App, profile string) map[string]*mcp.Tool {
	t.Helper()
	res, err := connect(t, a, Options{Profile: profile}).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

// pinnedApprover is an approver block that setup has finished, with made-up pins.
func pinnedApprover() *config.Approver {
	return &config.Approver{Kind: config.KindTouchID, TeamID: pendingTeam, KeySetHash: "sha256:" + strings.Repeat("0", 64)}
}

// A configured Touch ID approver that setup pinned is a write route on a system that runs the
// helper: the server advertises the write tool and plan_apply with no write provider, in core
// and full and never in reads. Without the approver, and without a provider, neither is
// advertised. plan_apply is annotated as the write it is although it now waits on a person.
func TestWriteToolsAreAdvertisedWithOnlyAnApprover(t *testing.T) {
	routes := func(block *config.Approver) *app.App {
		a := newApp(t, nil)
		a.Context = "test"
		a.Env.TouchID = true
		a.Loaded = &config.Loaded{Config: config.Config{
			Contexts: map[string]config.Context{"test": {TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{Read: config.Provider{Provider: "env"}}}},
			Gate: config.Gate{Approver: block},
		}}
		return a
	}
	withApprover := routes(pinnedApprover())
	for _, profile := range []string{"core", "full"} {
		tools := listed(t, withApprover, profile)
		for _, name := range []string{"device_set_tags", "plan_apply", "plan_status"} {
			if tools[name] == nil {
				t.Errorf("the %s profile does not advertise %s with only an approver", profile, name)
			}
		}
	}
	apply := listed(t, withApprover, "core")["plan_apply"]
	if apply == nil || apply.Annotations == nil || apply.Annotations.ReadOnlyHint || apply.Annotations.IdempotentHint {
		t.Errorf("plan_apply annotations = %+v, want a write that is not read-only or idempotent", apply)
	} else if apply.Annotations.DestructiveHint == nil || !*apply.Annotations.DestructiveHint || apply.Meta["anthropic/requiresUserInteraction"] != true {
		t.Errorf("plan_apply annotations = %+v, meta %v, want destructive and user interaction", apply.Annotations, apply.Meta)
	}
	for _, name := range []string{"device_set_tags", "plan_apply", "plan_status"} {
		if listed(t, withApprover, "reads")[name] != nil {
			t.Errorf("the reads profile advertises %s", name)
		}
	}
	none := listed(t, routes(nil), "core")
	for _, name := range []string{"device_set_tags", "plan_apply"} {
		if none[name] != nil {
			t.Errorf("%s is advertised with neither an approver nor a write provider", name)
		}
	}
}

// An approver that cannot be a write route here leaves the write tools unadvertised, each with
// the reason (R3-03): setup has not pinned it, or this system cannot run the helper. A call
// to one is tool_hidden with that reason. setup_writes stays where it is advertised, on a Mac,
// because it is how the pin is made.
func TestUnpinnedApproverHidesTheWriteToolsButNotSetup(t *testing.T) {
	for _, c := range []struct {
		name   string
		block  *config.Approver
		runs   bool
		reason string
	}{
		{"not pinned", &config.Approver{Kind: config.KindTouchID}, true, "run setup_writes on a Mac first"},
		{"off macOS", pinnedApprover(), false, "the Touch ID helper runs on macOS only"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newApp(t, nil)
			a.Context = "test"
			a.Env.TouchID = c.runs
			a.Loaded = &config.Loaded{Config: config.Config{
				Contexts: map[string]config.Context{"test": {TailnetID: apitest.Tailnet,
					Credentials: config.Credentials{Read: config.Provider{Provider: "env"}}}},
				Gate: config.Gate{Approver: c.block},
			}}
			tools := listed(t, a, "core")
			for _, name := range []string{"device_set_tags", "plan_apply"} {
				if tools[name] != nil {
					t.Errorf("%s is advertised although the approver cannot be used here", name)
				}
			}
			if tools["plan_status"] == nil {
				t.Error("plan_status is not advertised: plan control stays in the core profile")
			}
			if want := platform.TouchID; (tools["setup_writes"] != nil) != want {
				t.Errorf("setup_writes advertised = %v, want %v on this system", tools["setup_writes"] != nil, want)
			}
			cs := connect(t, a, Options{Profile: "core"})
			res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "plan_apply", Arguments: map[string]any{"planId": pendingPlanID}})
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || errorCode(t, res) != string(tkerr.ToolHidden) || !strings.Contains(text(res, 0), c.reason) {
				t.Errorf("plan_apply = %s, want tool_hidden saying %q", text(res, 0), c.reason)
			}
		})
	}
}
