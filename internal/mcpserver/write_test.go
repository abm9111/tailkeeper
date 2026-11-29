package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/registry"
)

type writeProbeIn struct {
	Device string   `json:"device" jsonschema:"the device ID"`
	Tags   []string `json:"tags,omitempty" jsonschema:"the tags to set"`
}

type writeProbeOut struct {
	Status string `json:"status"`
	PlanID string `json:"plan_id"`
}

func writeProbeToolFor(name string, tier registry.Tier, area, verb string) registry.Tool {
	return registry.Define(registry.Meta{
		Name: name, Area: area, Verb: verb, Summary: "Change a device through a plan.",
		Tier: tier, Stage: registry.StageGA, Credential: registry.CredWrite,
		Plans: true, Scopes: []string{"devices:core"}, Operations: []string{"POST /device/{id}/tags"},
		Title: "Change a device",
	}, func(context.Context, *registry.Env, writeProbeIn) (writeProbeOut, error) {
		return writeProbeOut{Status: "approval_required", PlanID: "0123456789ab"}, nil
	})
}

func writeProbeTool() registry.Tool {
	return writeProbeToolFor("zz_write_probe", registry.TierEscalation, "zz", "write-probe")
}

func addWriteProbe(t *testing.T, a *app.App) {
	t.Helper()
	if err := a.Registry.Add(writeProbeTool()); err != nil {
		t.Fatal(err)
	}
}

// writeEnabledApp is an App whose selected context has a write credential.
func writeEnabledApp(t *testing.T) *app.App {
	t.Helper()
	a := newApp(t, nil)
	a.Context = "test"
	a.Loaded = &config.Loaded{Config: config.Config{Contexts: map[string]config.Context{
		"test": {TailnetID: apitest.Tailnet, Credentials: config.Credentials{
			Write: &config.Provider{Provider: "exec", Command: []string{"/bin/true"}},
		}},
	}}}
	return a
}

func TestWriteToolHiddenWithoutWriteCredential(t *testing.T) {
	off := newApp(t, nil)
	addWriteProbe(t, off)
	cs := connect(t, off, Options{Profile: "full"})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == "zz_write_probe" {
			t.Fatal("a write tool is advertised without a write credential")
		}
	}
	called := callTool(t, cs, "zz_write_probe", map[string]any{"device": "nAAAA11CNTRL"})
	if !called.IsError || !strings.Contains(text(called, 0), "tool_hidden") {
		t.Fatalf("calling a hidden write tool = %v, want tool_hidden", text(called, 0))
	}

	on := writeEnabledApp(t)
	addWriteProbe(t, on)
	enabled := connect(t, on, Options{Profile: "full"})
	res, err = enabled.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range res.Tools {
		if tool.Name == "zz_write_probe" {
			found = true
		}
	}
	if !found {
		t.Fatal("a write tool is hidden although a write credential is configured")
	}
	reads := connect(t, on, Options{Profile: "reads"})
	res, err = reads.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == "zz_write_probe" {
			t.Fatal("the reads profile advertises a write tool")
		}
	}
}

func TestWriteToolAnnotationsFollowTier(t *testing.T) {
	r := registry.New()
	for _, c := range []struct {
		name, area, verb string
		tier             registry.Tier
	}{
		{"zz_rev", "zr", "one", registry.TierReversible},
		{"zz_esc", "ze", "one", registry.TierEscalation},
		{"zz_irr", "zi", "one", registry.TierIrreversible},
	} {
		if err := r.Add(writeProbeToolFor(c.name, c.tier, c.area, c.verb)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name             string
		destructive      bool
		requiresInteract bool
	}{
		{"zz_rev", false, false},
		{"zz_esc", true, true},
		{"zz_irr", true, true},
	} {
		tool, _ := r.Get(c.name)
		d, err := Describe(tool)
		if err != nil {
			t.Fatal(err)
		}
		if d.Annotations == nil || d.Annotations.ReadOnlyHint || d.Annotations.IdempotentHint {
			t.Errorf("%s annotations = %+v, want a non-read-only, non-idempotent write", c.name, d.Annotations)
			continue
		}
		if d.Annotations.DestructiveHint == nil || *d.Annotations.DestructiveHint != c.destructive {
			t.Errorf("%s destructiveHint = %v, want %v", c.name, d.Annotations.DestructiveHint, c.destructive)
		}
		if got := d.Meta["anthropic/requiresUserInteraction"] == true; got != c.requiresInteract {
			t.Errorf("%s requiresUserInteraction = %v, want %v", c.name, got, c.requiresInteract)
		}
	}
}

// Write tools are hidden when the SELECTED context has no write credential, even
// if another configured context has one: the server advertises what this session
// could actually run.
func TestWriteToolHiddenWhenSelectedContextHasNoWriteCredential(t *testing.T) {
	a := newApp(t, nil)
	a.Context = "test"
	a.Loaded = &config.Loaded{Config: config.Config{Contexts: map[string]config.Context{
		"test":  {TailnetID: apitest.Tailnet, Credentials: config.Credentials{Read: config.Provider{Provider: "env"}}},
		"other": {TailnetID: apitest.Tailnet, Credentials: config.Credentials{Write: &config.Provider{Provider: "exec", Command: []string{"/bin/true"}}}},
	}}}
	addWriteProbe(t, a)
	cs := connect(t, a, Options{Profile: "full"})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == "zz_write_probe" {
			t.Fatal("a write tool is advertised although the selected context has no write credential")
		}
	}
	// Plan control is not a read: it stays out of the reads profile even though
	// plan_status needs no credential, and core advertises it.
	reads := connect(t, a, Options{Profile: "reads"})
	res, err = reads.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == "plan_status" || tool.Name == "plan_apply" {
			t.Fatalf("plan control %s is advertised in the reads profile", tool.Name)
		}
	}
	core := connect(t, a, Options{Profile: "core"})
	res, err = core.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range res.Tools {
		found = found || tool.Name == "plan_status"
	}
	if !found {
		t.Fatal("plan_status is not advertised in the core profile")
	}
}

// plan_apply never approves itself: a signature file that does not verify is
// refused before the gate or the executor is reached.
func TestMCPApplyPlanRefusesAnInvalidSignature(t *testing.T) {
	plansDir := filepath.Join(t.TempDir(), "plans")
	if err := os.Mkdir(plansDir, 0o700); err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(t.TempDir(), "allowed_signers")
	line := `owner@example.com namespaces="tailkeeper-plan" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f` + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := plan.Plan{
		Version: plan.Version, ID: "0123456789ab", Context: "test", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:b"]}`),
			Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
			PreImage:     json.RawMessage(`["tag:a"]`), Undo: "restore_pre_image", Summary: "Set tags",
			Operations: []string{"POST /api/v2/device/nAAAA11CNTRL/tags"},
		}},
	}
	// The plan file carries an approval. It is not the authority: only the signature
	// beside the file is, and that signature does not verify.
	p.Approval = &plan.Approval{Approver: "signature", Principal: "owner@example.com",
		Assurance: "presence", At: now}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	data, err := plan.Canonical(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plansDir, p.ID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	st := plan.Store{Dir: plansDir}
	if err := st.SaveSignature(p.ID, []byte("not a signature\n")); err != nil {
		t.Fatal(err)
	}
	a := writeEnabledApp(t)
	a.Loaded.Config.Gate = config.Gate{PlansDir: plansDir, AllowedSigners: allowed}
	a.Env.ApplyPlan = a.ApplyPlan
	cs := connect(t, a, Options{Profile: "full"})
	res := callTool(t, cs, "plan_apply", map[string]any{"planId": p.ID})
	if !res.IsError || !strings.Contains(strings.ToLower(text(res, 0)), "signature") {
		t.Fatalf("plan_apply with an invalid signature = %v, want a signature refusal", text(res, 0))
	}
}
