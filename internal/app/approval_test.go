//go:build !windows

package app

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
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/registry"
)

// approvalPlanID is the ID of the plan approvalApp saves.
const approvalPlanID = "0123456789ab"

// approvalTiming gives every wait of a session room on a loaded machine.
var approvalTiming = approver.Timing{Hello: 5 * time.Second, ResultBound: 30 * time.Second, CancelWait: 5 * time.Second}

// pendingClock is the After of an approval service whose pending wait ends at once, so a
// test sees what a call that waited that long sees, without waiting. It records every
// duration it was asked for; every other wait is real.
type pendingClock struct {
	mu    sync.Mutex
	asked []time.Duration
}

func (c *pendingClock) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.asked = append(c.asked, d)
	c.mu.Unlock()
	if d == approval.DefaultPending {
		fired := make(chan time.Time, 1)
		fired <- time.Now()
		return fired
	}
	return time.After(d)
}

// askedFor reports whether a wait of exactly d was started.
func (c *pendingClock) askedFor(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, a := range c.asked {
		if a == d {
			return true
		}
	}
	return false
}

// approvalApp is an App whose gate names the fake helper f, with an approval service over
// it (whose After is clock's, when there is one), an audit log and a store holding one
// unsigned plan, approvalPlanID. The service is closed when the test ends.
func approvalApp(t *testing.T, f *helpertest.Fake, clock *pendingClock) (*App, plan.Store) {
	t.Helper()
	state := t.TempDir()
	plansDir := filepath.Join(state, "plans")
	loaded := &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"p": {
				TailnetID:   apitest.Tailnet,
				Credentials: config.Credentials{Read: config.Provider{Provider: "env"}},
			}},
			Gate: config.Gate{PlansDir: plansDir, Approver: &config.Approver{
				Kind: config.KindTouchID, TeamID: approvalTeam, KeySetHash: f.PinnedHash(),
			}},
		},
		Dirs: config.Dirs{State: state, Logs: state},
	}
	path := filepath.Join(state, audit.FileName)
	log, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := approval.Options{NewLauncher: f.Factory(), Timing: approvalTiming}
	if clock != nil {
		o.After = clock.after
	}
	svc := approval.New(o)
	t.Cleanup(svc.Close)
	a := &App{Context: "p", Tailnet: apitest.Tailnet, Loaded: loaded, Audit: log, AuditPath: path, AuditReads: "metadata", Approval: svc}

	st := plan.Store{Dir: plansDir}
	now := time.Now().UTC()
	args, err := json.Marshal(map[string]any{"device": "nAAAA11CNTRL", "tags": []string{"tag:b"}})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := plan.Canonical([]string{"tag:a"})
	if err != nil {
		t.Fatal(err)
	}
	p := plan.Plan{
		Version: plan.Version, ID: approvalPlanID, Context: "p", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: args,
			Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
			PreImage:     pre, Undo: "restore_pre_image", Summary: "Set tags",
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

// helperHasPlan waits until the fake helper has read the approve frame, so the window is
// open in the way a person would see it.
func helperHasPlan(t *testing.T, f *helpertest.Fake) {
	t.Helper()
	select {
	case <-f.ApproveReceived():
	case <-time.After(10 * time.Second):
		t.Fatal("the fake helper never read the plan")
	}
}

// A plan the service knows nothing of has no status, and neither has an App with no service.
func TestApprovalStatusOfUnknownPlan(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	a, _ := approvalApp(t, f, nil)
	if s, ok := a.ApprovalStatusOf(approvalPlanID); ok || s != (registry.ApprovalStatus{}) {
		t.Errorf("ApprovalStatusOf = %+v, %v, want nothing for a plan nobody asked about", s, ok)
	}
	for name, bare := range map[string]*App{"no service": {}, "no App": nil} {
		if s, ok := bare.ApprovalStatusOf(approvalPlanID); ok || s != (registry.ApprovalStatus{}) {
			t.Errorf("%s: ApprovalStatusOf = %+v, %v, want nothing", name, s, ok)
		}
		if bare.ApprovalService() != nil {
			t.Errorf("%s: ApprovalService is not nil", name)
		}
	}
}

// A second plan_apply for a plan whose window is open joins it: it also answers pending, no
// second helper starts, and the audit log holds one intent line. An agent that polls
// plan_apply instead of plan_status cannot open a second popup.
func TestApplyPlanTwiceWhileLiveIsStillPending(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	clock := &pendingClock{}
	a, st := approvalApp(t, f, clock)
	first, err := a.ApplyPlan(context.Background(), approvalPlanID)
	if !errors.Is(err, approval.ErrPending) || first.ID != approvalPlanID {
		t.Fatalf("first ApplyPlan = %q, %v, want the plan and approval_pending", first.ID, err)
	}
	helperHasPlan(t, f)
	second, err := a.ApplyPlan(context.Background(), approvalPlanID)
	if !errors.Is(err, approval.ErrPending) || second.ID != approvalPlanID {
		t.Fatalf("second ApplyPlan = %q, %v, want the plan and approval_pending", second.ID, err)
	}
	if got := f.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want one helper for two applies", got)
	}
	if !st.Used(approvalPlanID) {
		t.Error("the plan is not claimed while its window is open")
	}
	data, err := os.ReadFile(a.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), `"write_intent"`); n != 1 {
		t.Errorf("the audit log holds %d intent lines, want 1", n)
	}
	if !clock.askedFor(approval.DefaultPending) {
		t.Error("ApplyPlan did not wait approval.DefaultPending before it answered pending")
	}
}

// The status of a plan is the open window while it lasts, and then the last attempt when it
// ended without a write: the text is the code and Go's own message, at most 300 bytes.
func TestApprovalStatusOfReportsTheOpenWindowThenTheLastAttempt(t *testing.T) {
	f := helpertest.New(t, helpertest.Holds)
	a, st := approvalApp(t, f, &pendingClock{})
	if _, err := a.ApplyPlan(context.Background(), approvalPlanID); !errors.Is(err, approval.ErrPending) {
		t.Fatalf("ApplyPlan: %v, want approval_pending", err)
	}
	helperHasPlan(t, f)
	if s, ok := a.ApprovalStatusOf(approvalPlanID); !ok || !s.Pending || s.LastAttempt != "" {
		t.Fatalf("while the window is open: %+v, %v, want pending and no attempt", s, ok)
	}
	live, ok := a.Approval.LookupApprove(approvalPlanID)
	if !ok {
		t.Fatal("the service does not know the session it started")
	}
	live.Cancel()
	select {
	case <-live.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the cancelled session did not end")
	}
	s, ok := a.ApprovalStatusOf(approvalPlanID)
	if !ok || s.Pending {
		t.Fatalf("after the cancel: %+v, %v, want a finished attempt", s, ok)
	}
	if !strings.HasPrefix(s.LastAttempt, "approval_denied: ") || !strings.Contains(s.LastAttempt, "cancelled") || len(s.LastAttempt) > 300 {
		t.Errorf("lastAttempt = %q, want approval_denied naming the cancel, at most 300 bytes", s.LastAttempt)
	}
	if st.Used(approvalPlanID) {
		t.Error("a cancelled approval kept the claim: the plan cannot be applied again")
	}
}
