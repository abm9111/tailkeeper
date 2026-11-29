package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
)

// planHarness gives a harness an App with a loaded configuration and one saved
// plan. hostile puts a terminal escape in the plan's summary, the way a tag
// chosen by a tailnet member could.
func planHarness(t *testing.T, hostile bool) (*harness, plan.Store, plan.Plan) {
	t.Helper()
	h := newHarness(t, nil)
	state := t.TempDir()
	plansDir := filepath.Join(state, "plans")
	loaded := &config.Loaded{
		Config: config.Config{Gate: config.Gate{PlansDir: plansDir}},
		Dirs:   config.Dirs{State: state},
	}
	h.app.Loaded = loaded
	h.app.Context = "test"
	h.app.Env.Config = loaded
	h.app.Env.Context = "test"
	h.app.Env.Tailnet = apitest.Tailnet
	st := plan.Store{Dir: plansDir}
	now := time.Now().UTC()
	summary := "set tag:new"
	if hostile {
		summary = "set tag:\x1b[31mred\x1b[0m"
	}
	p := plan.Plan{
		Version: plan.Version, ID: "0123456789ab", Context: "test", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes:       []string{"devices:core"},
			Args:         json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:new"]}`),
			Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
			PreImage:     json.RawMessage(`["tag:old"]`), Undo: "restore_pre_image",
			Summary:    summary,
			Operations: []string{"POST /api/v2/device/nAAAA11CNTRL/tags"},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	return h, st, p
}

func TestPlanShowEscapesHostileTags(t *testing.T) {
	h, _, p := planHarness(t, true)
	if code := h.run("plan", "show", p.ID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	out := h.out.String()
	if strings.Contains(out, "\x1b") {
		t.Errorf("plan show printed a raw escape:\n%s", out)
	}
	if !strings.Contains(out, `\u{001B}`) {
		t.Errorf("plan show did not render the escape visibly:\n%s", out)
	}
	for _, want := range []string{p.ID, "escalation", "access_grant", `["tag:old"]`, "POST /api/v2/device/nAAAA11CNTRL/tags"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan show lacks %q:\n%s", want, out)
		}
	}
}

func TestSignRefusesWithoutATerminal(t *testing.T) {
	h, st, p := planHarness(t, false)
	if code := h.run("plan", "sign", p.ID, "--key", filepath.Join(t.TempDir(), "k")); code != 3 {
		t.Fatalf("exit %d, want 3: %s", code, h.err)
	}
	if !strings.Contains(h.err.String(), "terminal") {
		t.Errorf("stderr = %q, want a refusal naming the terminal", h.err)
	}
	if _, err := filepath.Glob(filepath.Join(st.Dir, "*.sig")); err != nil {
		t.Fatal(err)
	}
	if got, _ := filepath.Glob(filepath.Join(st.Dir, "*.sig")); len(got) != 0 {
		t.Errorf("signature files = %v, want none", got)
	}
}

func TestApplyWithoutSignatureIsApprovalRequired(t *testing.T) {
	h, _, p := planHarness(t, false)
	if code := h.run("plan", "apply", p.ID); code != 10 {
		t.Fatalf("exit %d, want 10: %s", code, h.err)
	}
	if !strings.Contains(h.err.String(), "approval_required") {
		t.Errorf("stderr = %q, want approval_required", h.err)
	}
}

func TestExecPlanRefusesDirectCall(t *testing.T) {
	h, _, p := planHarness(t, false)
	h.r.Getenv = func(string) string { return "" }
	if code := h.run("__exec-plan", p.ID); code != 2 {
		t.Fatalf("exit %d, want 2: %s", code, h.err)
	}
	if !strings.Contains(h.err.String(), "internal") {
		t.Errorf("stderr = %q, want a refusal saying the command is internal", h.err)
	}
}
