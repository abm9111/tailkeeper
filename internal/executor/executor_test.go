package executor_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

const childDevice = "nAAAA11CNTRL"

func testStore(t *testing.T) plan.Store {
	t.Helper()
	return plan.Store{Dir: filepath.Join(t.TempDir(), "plans")}
}

func testConfig(t *testing.T) *config.Loaded {
	t.Helper()
	return &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"p": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}},
				},
			}},
		},
		Dirs: config.Dirs{State: t.TempDir()},
	}
}

func writeEnv(name string) string {
	switch name {
	case creds.EnvWriteClientID:
		return apitest.ClientID
	case creds.EnvWriteClientSecret:
		return apitest.ClientSecret
	}
	return ""
}

func options(f *apitest.Fake) api.Options {
	return api.Options{BaseURL: f.URL(), Sleep: func(context.Context, time.Duration) error { return nil }}
}

func projection(tags []string) string {
	canonical, _ := plan.Canonical(tags)
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// approvedPlan saves a one-step device_set_tags plan. approved adds the
// signature approval; without it the plan is pending.
func approvedPlan(t *testing.T, st plan.Store, approved bool, current, desired []string) plan.Plan {
	t.Helper()
	args, err := json.Marshal(map[string]any{"device": childDevice, "tags": desired})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := plan.Canonical(current)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := plan.Plan{
		Version: plan.Version, ID: "0123456789ab", Context: "p", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: args,
			Precondition: plan.Precondition{Kind: "projection", Value: projection(current)},
			PreImage:     pre, Undo: "restore_pre_image", Summary: "Set tags",
			Operations: []string{"POST /api/v2/device/" + childDevice + "/tags"},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	if approved {
		p.Approval = &plan.Approval{Approver: "signature", Principal: "owner@example.com",
			Assurance: "session", At: now}
		loaded, err := st.Approve(p.ID, *p.Approval)
		if err != nil {
			t.Fatal(err)
		}
		return loaded
	}
	return p
}

func childOutput(ctx context.Context, cfg *config.Loaded, st plan.Store, id string, f *apitest.Fake) []byte {
	r := executor.RunChildWith(ctx, cfg, st, id, writeEnv, options(f))
	b, _ := json.Marshal(r)
	return append(b, '\n')
}

// stubApp is the executor.App the parent tests use.
type stubApp struct {
	intents, results int
	intentErr        error
	provider         config.Provider
	gate             config.Gate
	state            string
}

func (s *stubApp) RecordIntent(plan.Plan) error { s.intents++; return s.intentErr }
func (s *stubApp) RecordResult(plan.Plan, plan.Result) error {
	s.results++
	return nil
}
func (s *stubApp) GateConfig() (config.Gate, string)      { return s.gate, s.state }
func (s *stubApp) WriteProvider() (config.Provider, bool) { return s.provider, true }
func (s *stubApp) ContextName() string                    { return "p" }

func newStub(t *testing.T) *stubApp {
	t.Helper()
	return &stubApp{provider: config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}}, state: t.TempDir()}
}

func TestApplyRefusesUnsignedPlan(t *testing.T) {
	st := testStore(t)
	approvedPlan(t, st, false, []string{"tag:a"}, []string{"tag:b"})
	spawned := 0
	a := newStub(t)
	_, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab",
		func(context.Context, []string, string, []string) ([]byte, error) {
			spawned++
			return nil, nil
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.SignatureRequired {
		t.Fatalf("err = %v, want signature_required", err)
	}
	if spawned != 0 {
		t.Errorf("spawned %d children, want 0", spawned)
	}
}

// The child checks the gate again: a kill switch turned on between the parent's
// check and the child's stops the write.
func TestChildRechecksTheGate(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t)
	a.state = cfg.Dirs.State
	spawn := func(ctx context.Context, _ []string, _ string, _ []string) ([]byte, error) {
		if err := writeFile(gate.KillSwitchPath(cfg.Dirs.State)); err != nil {
			t.Fatal(err)
		}
		return childOutput(ctx, cfg, st, "0123456789ab", f), nil
	}
	p, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab", spawn)
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != "failed" || !strings.Contains(p.Results[0].Detail, string(tkerr.KillSwitch)) {
		t.Fatalf("results = %+v, want a failure naming kill_switch", p.Results)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0", len(f.Writes()))
	}
}

func writeFile(path string) error {
	return os.WriteFile(path, nil, 0o600)
}

func TestDriftAbortsWithPreconditionFailed(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, st, true, []string{"tag:a"}, []string{"tag:b"})
	f.SetDevice(childDevice, []string{"tag:other"})
	r := executor.RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, options(f))
	if r.Status != "failed" || r.Detail != string(tkerr.PreconditionFailed) {
		t.Fatalf("result = %+v, want failed precondition_failed", r)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0", len(f.Writes()))
	}
}

func TestChildSendsOnlyThePlansOperation(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, st, true, []string{"tag:a"}, []string{"tag:b"})
	r := executor.RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, options(f))
	if r.Status != "applied" {
		t.Fatalf("result = %+v, want applied", r)
	}
	writes := f.Writes()
	if len(writes) != 1 {
		t.Fatalf("%d writes, want exactly 1", len(writes))
	}
	if got, want := writes[0].Path, "/api/v2/device/"+childDevice+"/tags"; got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
	if got := writes[0].Tags; len(got) != 1 || got[0] != "tag:b" {
		t.Errorf("tags = %v, want [tag:b]", got)
	}
	form := f.TokenForm()
	if got := form.Get("scope"); got != "devices:core" {
		t.Errorf("token scope = %q, want devices:core", got)
	}
	if got := form.Get("tags"); got != "tag:b" {
		t.Errorf("token tags = %q, want tag:b", got)
	}
}

// A 5xx may have landed, so the child is not retried and the target is read once
// more.
func TestOutcomeUnknownReReadsOnce(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	f.JSON("POST", api.Path("device/%s/tags", childDevice), 503, `{"message":"temporarily unavailable"}`)
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, st, true, []string{"tag:a"}, []string{"tag:b"})
	r := executor.RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, options(f))
	if r.Status != "outcome_unknown" {
		t.Fatalf("result = %+v, want outcome_unknown", r)
	}
	if len(f.Writes()) != 1 {
		t.Errorf("%d writes, want 1: a write is never retried", len(f.Writes()))
	}
	reads := 0
	for _, req := range f.Requests() {
		if req.Method == "GET" && req.Path == "/api/v2/device/"+childDevice {
			reads++
		}
	}
	if reads != 2 {
		t.Errorf("%d reads of the target, want 2: one before the write, one after", reads)
	}
}

func TestSecondApplyIsPlanUsed(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t)
	spawn := func(ctx context.Context, _ []string, _ string, _ []string) ([]byte, error) {
		return childOutput(ctx, cfg, st, "0123456789ab", f), nil
	}
	p, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab", spawn)
	if err != nil || len(p.Results) != 1 || p.Results[0].Status != "applied" {
		t.Fatalf("ApplyWith = %+v, %v", p, err)
	}
	_, err = executor.ApplyWith(context.Background(), a, st, "0123456789ab", spawn)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanUsed {
		t.Fatalf("second ApplyWith = %v, want plan_used", err)
	}
	if len(f.Writes()) != 1 {
		t.Errorf("%d writes, want 1: a plan runs once", len(f.Writes()))
	}
}

// The child's result goes to the audit log and to an agent: it carries no
// credential-shaped text.
func TestChildOutputHasNoSecret(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, st, true, []string{"tag:a"}, []string{"tag:b"})
	b := childOutput(context.Background(), cfg, st, "0123456789ab", f)
	s := strings.ToLower(string(b))
	for _, canary := range []string{strings.ToLower(apitest.ClientSecret), "secret", "bearer", "token", "tskey-"} {
		if strings.Contains(s, canary) {
			t.Errorf("child result holds %q: %s", canary, b)
		}
	}
}

// No intent line, no write: the executor fails closed.
func TestIntentFailureMeansNoWrite(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	st := testStore(t)
	approvedPlan(t, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t)
	a.intentErr = errors.New("the audit log is full")
	spawned := 0
	_, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab",
		func(context.Context, []string, string, []string) ([]byte, error) {
			spawned++
			return nil, nil
		})
	if err == nil {
		t.Fatal("ApplyWith = nil error, want the audit failure")
	}
	if spawned != 0 {
		t.Errorf("spawned %d children, want 0", spawned)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0", len(f.Writes()))
	}
}
