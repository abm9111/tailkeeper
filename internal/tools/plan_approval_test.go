//go:build !windows

package tools_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// approverTeam and approverHash are the made-up pins of the approver block these tests use.
// The planner never reads them; the config only needs the block to name the helper.
const approverTeam = "ABCDE12345"

var approverHash = "sha256:" + strings.Repeat("0", 64)

// onlyTheApprover makes the context of env reach a write through the Touch ID approver and
// nothing else: it drops the write provider, names no signer list, pins the approver and says
// that the process can run the helper.
func onlyTheApprover(env *registry.Env) {
	cctx := env.Config.Config.Contexts["prod"]
	cctx.Credentials.Write = nil
	env.Config.Config.Contexts["prod"] = cctx
	env.Config.Config.Gate.Approver = &config.Approver{Kind: config.KindTouchID, TeamID: approverTeam, KeySetHash: approverHash}
	env.TouchID = true
}

// statusView is the part of plan_status's answer these tests read.
type statusView struct {
	PlanID        string   `json:"planId"`
	Status        string   `json:"status"`
	EffectiveTier string   `json:"effectiveTier"`
	Summary       string   `json:"summary"`
	Digest        string   `json:"digest"`
	Expires       string   `json:"expires"`
	ApproveVia    []string `json:"approveVia"`
	LastAttempt   string   `json:"lastAttempt"`
}

// statusOf runs plan_status for id.
func statusOf(t *testing.T, env *registry.Env, id string) statusView {
	t.Helper()
	out, err := call(t, newRegistry(t), env, "plan_status", `{"planId":"`+id+`"}`)
	if err != nil {
		t.Fatalf("plan_status: %v", err)
	}
	var v statusView
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("decode plan_status: %v", err)
	}
	return v
}

// A context whose gate names the Touch ID helper has a write route although it has no write
// provider: the planner makes the plan (ruling C2).
func TestPlannerAcceptsATouchIDApproverAsAWriteRoute(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
	onlyTheApprover(env)
	r := setTags(t, env, "tag:a", "tag:b")
	if r.Status != "approval_required" {
		t.Fatalf("status = %q, want approval_required", r.Status)
	}
	if p := mustPlan(t, st, r.PlanID); p.Steps[0].Tool != "device_set_tags" {
		t.Errorf("the plan's tool is %q, want device_set_tags", p.Steps[0].Tool)
	}
}

// The receipt and plan_status tell the agent how the plan is approved: plan_apply opens the
// helper's window when the gate names the helper and no signer list is configured; with a
// signer list, or no helper, the person signs on the command line as before.
func TestReceiptOffersPlanApplyForTouchID(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(*registry.Env)
		touch bool
	}{
		{"an approver and no signers", onlyTheApprover, true},
		{"an approver beside a signer list", func(env *registry.Env) {
			onlyTheApprover(env)
			env.Config.Config.Gate.AllowedSigners = "/etc/tailkeeper/allowed_signers"
		}, false},
		{"a signer list and no approver", func(env *registry.Env) {
			env.Config.Config.Gate.AllowedSigners = "/etc/tailkeeper/allowed_signers"
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, env, _ := planEnv(t, "tagged-devices", []string{"tag:a"})
			c.setup(env)
			r := setTags(t, env, "tag:a", "tag:b")
			want := []string{"tailkeeper plan sign " + r.PlanID, "tailkeeper plan apply " + r.PlanID}
			if c.touch {
				want = []string{"plan_apply " + r.PlanID, "tailkeeper plan apply " + r.PlanID}
			}
			if !slices.Equal(r.ApproveVia, want) {
				t.Errorf("receipt approve_via = %v, want %v", r.ApproveVia, want)
			}
			if got := statusOf(t, env, r.PlanID).ApproveVia; !slices.Equal(got, want) {
				t.Errorf("plan_status approveVia = %v, want %v", got, want)
			}
		})
	}
}

// plan_status shows the last failed attempt while the plan is pending, so an agent that was
// told approval_denied or approval_timeout can say why and apply again. Once the plan has an
// outcome the outcome is what happened, and no attempt is shown.
func TestPlanStatusShowsTheLastAttempt(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
	r := setTags(t, env, "tag:b")
	const attempt = "approval_denied: the approval was cancelled before anyone answered"
	env.ApprovalStatus = func(id string) (registry.ApprovalStatus, bool) {
		return registry.ApprovalStatus{LastAttempt: attempt}, id == r.PlanID
	}
	got := statusOf(t, env, r.PlanID)
	if got.Status != plan.StatusPending || got.LastAttempt != attempt {
		t.Fatalf("status %q, lastAttempt %q, want pending with %q", got.Status, got.LastAttempt, attempt)
	}
	if err := st.SaveResult(r.PlanID, []plan.Result{{Step: 0, Status: plan.StatusApplied, HTTPStatus: 200}}); err != nil {
		t.Fatal(err)
	}
	got = statusOf(t, env, r.PlanID)
	if got.Status != plan.StatusApplied || got.LastAttempt != "" {
		t.Errorf("status %q, lastAttempt %q, want applied and no attempt", got.Status, got.LastAttempt)
	}
}

// A plan whose window is open on the owner's Mac is claimed, so the store calls it used:
// plan_status answers approval_pending from the service, with the plan's own facts and no
// way to approve it, since the window is already open.
func TestPlanStatusDescribesAPlanWhoseWindowIsOpen(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
	onlyTheApprover(env)
	r := setTags(t, env, "tag:a", "tag:b")
	if err := st.MarkUsed(r.PlanID); err != nil {
		t.Fatal(err)
	}
	env.ApprovalStatus = func(id string) (registry.ApprovalStatus, bool) {
		return registry.ApprovalStatus{Pending: true, LastAttempt: "left over from an earlier try"}, id == r.PlanID
	}
	got := statusOf(t, env, r.PlanID)
	if got.Status != "approval_pending" || got.PlanID != r.PlanID {
		t.Fatalf("status %q for plan %q, want approval_pending for %s", got.Status, got.PlanID, r.PlanID)
	}
	if got.EffectiveTier != r.EffectiveTier || got.Digest != r.Digest || got.Summary != r.Summary || got.Expires != r.Expires {
		t.Errorf("pending fields = %+v, want the receipt's tier, digest, summary and expiry", got)
	}
	if len(got.ApproveVia) != 0 || got.LastAttempt != "" {
		t.Errorf("approveVia %v and lastAttempt %q, want neither while the window is open", got.ApproveVia, got.LastAttempt)
	}
	// A plan file that cannot be read still reports the open window, with what it knows.
	if err := os.Remove(filepath.Join(st.Dir, r.PlanID+".json")); err != nil {
		t.Fatal(err)
	}
	missing := statusOf(t, env, r.PlanID)
	if missing.Status != "approval_pending" || missing.Summary != "" || missing.Digest != "" {
		t.Errorf("status %q, summary %q, digest %q, want approval_pending and nothing of the plan", missing.Status, missing.Summary, missing.Digest)
	}
}

// A person's deny is final: the store reports denied, and plan_status passes it through
// with none of the plan's fields.
func TestPlanStatusReportsADeniedPlanAsDenied(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
	r := setTags(t, env, "tag:b")
	if err := st.MarkDenied(r.PlanID); err != nil {
		t.Fatal(err)
	}
	got := statusOf(t, env, r.PlanID)
	if got.Status != plan.StatusDenied || got.Summary != "" || len(got.ApproveVia) != 0 {
		t.Errorf("status %q, summary %q, approveVia %v, want denied and nothing else", got.Status, got.Summary, got.ApproveVia)
	}
}

// plan_apply returns approval_pending, not an error, when the apply is still waiting on the
// person: the plan's ID, no results, and the sentence that sends the agent to plan_status.
func TestPlanApplyAnswersApprovalPendingForAnErrPending(t *testing.T) {
	const id = "0123456789ab"
	_, env, _ := planEnv(t, "tagged-devices", []string{"tag:a"})
	env.ApplyPlan = func(_ context.Context, id string) (plan.Plan, error) {
		return plan.Plan{ID: id}, fmt.Errorf("waiting: %w", approval.ErrPending)
	}
	out, err := call(t, newRegistry(t), env, "plan_apply", `{"planId":"`+id+`"}`)
	if err != nil {
		t.Fatalf("plan_apply: %v", err)
	}
	var got struct {
		PlanID  string        `json:"planId"`
		Status  string        `json:"status"`
		Results []plan.Result `json:"results"`
		Message string        `json:"message"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.PlanID != id || got.Status != "approval_pending" || got.Results == nil || len(got.Results) != 0 {
		t.Errorf("output = %+v, want approval_pending for %s with an empty results list", got, id)
	}
	if !strings.Contains(got.Message, "plan_status") || !strings.Contains(got.Message, "do not call plan_apply again") {
		t.Errorf("message = %q, want it to send the agent to plan_status", got.Message)
	}
	// Any other error is still an error, with its own code.
	env.ApplyPlan = func(context.Context, string) (plan.Plan, error) {
		return plan.Plan{}, tkerr.New(tkerr.ApprovalDenied, "the person denied it", "make a new plan")
	}
	if _, err := call(t, newRegistry(t), env, "plan_apply", `{"planId":"`+id+`"}`); code(err) != tkerr.ApprovalDenied {
		t.Errorf("err = %v, want approval_denied", err)
	}
}

// The pending answer tells the agent that no plan_apply call closes the window it has been
// told about: not this one, which has answered, and not a later one for the same plan, which
// only joins the window the first call opened. The owner answers it, the helper closes it
// after 15 minutes, or the server's shutdown does.
func TestApprovalPendingMessageSaysNoLaterCallClosesTheWindow(t *testing.T) {
	const id = "0123456789ab"
	_, env, _ := planEnv(t, "tagged-devices", []string{"tag:a"})
	env.ApplyPlan = func(_ context.Context, id string) (plan.Plan, error) {
		return plan.Plan{ID: id}, approval.ErrPending
	}
	out, err := call(t, newRegistry(t), env, "plan_apply", `{"planId":"`+id+`"}`)
	if err != nil {
		t.Fatalf("plan_apply: %v", err)
	}
	var got struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Cancelling this call does not close the window",
		"neither does cancelling a later plan_apply call for the same plan",
		"closes when this server shuts down",
		"after 15 minutes",
	} {
		if !strings.Contains(got.Message, want) {
			t.Errorf("message = %q, want it to say %q", got.Message, want)
		}
	}
}
