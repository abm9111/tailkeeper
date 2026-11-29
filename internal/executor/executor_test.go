package executor_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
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
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

const childDevice = "nAAAA11CNTRL"

func testStore(t *testing.T) plan.Store {
	t.Helper()
	return plan.Store{Dir: filepath.Join(t.TempDir(), "plans")}
}

func testConfig(t *testing.T) *config.Loaded {
	t.Helper()
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("/usr/bin/ssh-keygen is not installed")
	}
	state := t.TempDir()
	key := filepath.Join(state, "test-key")
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(state, "allowed_signers")
	line := `owner@example.com namespaces="tailkeeper-plan" ` + strings.TrimSpace(string(pub)) + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"p": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}},
				},
			}},
			Gate: config.Gate{AllowedSigners: allowed, SSHKeygen: keygen},
		},
		Dirs: config.Dirs{State: state},
	}
}

// signPlan signs the sealed plan file bytes with the key testConfig made.
func signPlan(t *testing.T, cfg *config.Loaded, st plan.Store, id string) {
	t.Helper()
	p, err := st.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	data, err := executor.SealedBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Keygen{Path: cfg.Config.Gate.SSHKeygen}.Sign(context.Background(), filepath.Join(cfg.Dirs.State, "test-key"), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(id, sig); err != nil {
		t.Fatal(err)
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

// approvedPlan saves a one-step device_set_tags plan. approved signs the plan file
// bytes with cfg's key and writes the intent marker, so the parent and the child
// can verify and run it; without it the plan is unsigned.
func approvedPlan(t *testing.T, cfg *config.Loaded, st plan.Store, approved bool, current, desired []string) plan.Plan {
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
		signPlan(t, cfg, st, p.ID)
		if err := st.MarkIntent(p.ID); err != nil {
			t.Fatal(err)
		}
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
	approvedPlan(t, nil, st, false, []string{"tag:a"}, []string{"tag:b"})
	spawned := 0
	a := newStub(t)
	_, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab",
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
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
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t)
	a.state, a.gate = cfg.Dirs.State, cfg.Config.Gate
	spawn := func(ctx context.Context, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		if err := writeFile(gate.KillSwitchPath(cfg.Dirs.State)); err != nil {
			t.Fatal(err)
		}
		return childOutput(ctx, cfg, st, "0123456789ab", f), nil, nil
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
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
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
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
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
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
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
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t)
	a.state, a.gate = cfg.Dirs.State, cfg.Config.Gate
	spawn := func(ctx context.Context, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		return childOutput(ctx, cfg, st, "0123456789ab", f), nil, nil
	}
	p, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab", spawn)
	if err != nil || len(p.Results) != 1 || p.Results[0].Status != "applied" {
		t.Fatalf("ApplyWith = %+v, %v", p, err)
	}
	if a.results != 1 {
		t.Errorf("RecordResult calls = %d, want 1", a.results)
	}
	saved, err := st.LoadResult("0123456789ab")
	if err != nil || len(saved) != 1 || saved[0].Status != "applied" {
		t.Errorf("persisted result = %+v, %v, want one applied result", saved, err)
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
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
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
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t)
	a.state, a.gate = cfg.Dirs.State, cfg.Config.Gate
	a.intentErr = errors.New("the audit log is full")
	spawned := 0
	_, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab",
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if err == nil {
		t.Fatal("ApplyWith = nil error, want the audit failure")
	}
	if spawned != 0 {
		t.Errorf("spawned %d children, want 0", spawned)
	}
	if st.Used("0123456789ab") {
		t.Error("a failed intent left the plan used")
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0", len(f.Writes()))
	}
}

// A 2xx whose read-back does not hold the plan's tags is outcome_unknown: the
// write may have landed somewhere else or been undone, and the result must not
// claim it failed.
func TestReadBackMismatchIsOutcomeUnknown(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	f.JSON("POST", api.Path("device/%s/tags", childDevice), http.StatusOK, `{}`)
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	r := executor.RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, options(f))
	if r.Status != "outcome_unknown" || !strings.Contains(r.Detail, "read-back") {
		t.Fatalf("result = %+v, want outcome_unknown naming the read-back", r)
	}
}

// The child runs only a plan whose parent recorded the intent. A direct caller
// that made a plan file cannot make the child write it.
func TestChildRefusesWithoutIntent(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	if err := os.Remove(filepath.Join(st.Dir, "0123456789ab.intent")); err != nil {
		t.Fatal(err)
	}
	r := executor.RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, options(f))
	if r.Status != "failed" || r.Detail != string(tkerr.PlanInvalid) {
		t.Fatalf("result = %+v, want failed plan_invalid", r)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0", len(f.Writes()))
	}
}

// The run marker is taken once: a second child is refused with plan_used before
// it sends anything.
func TestSecondChildRunIsPlanUsed(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	first := executor.RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, options(f))
	if first.Status != "applied" {
		t.Fatalf("first run = %+v, want applied", first)
	}
	second := executor.RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, options(f))
	if second.Status != "failed" || second.Detail != string(tkerr.PlanUsed) {
		t.Fatalf("second run = %+v, want failed plan_used", second)
	}
	if len(f.Writes()) != 1 {
		t.Errorf("%d writes, want 1", len(f.Writes()))
	}
}

// A child that wrote no result line leaves outcome_unknown, and its standard error,
// capped and sanitized, is persisted with it.
func TestChildStderrIsCappedSanitizedAndPersisted(t *testing.T) {
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t)
	a.state, a.gate = cfg.Dirs.State, cfg.Config.Gate
	stderr := append([]byte("\x1b[31m"), bytes.Repeat([]byte("x"), 5000)...)
	spawn := func(context.Context, []string, string, []string) ([]byte, []byte, error) {
		return []byte("not a result\n"), stderr, nil
	}
	p, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab", spawn)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Results) != 1 || p.Results[0].Status != "outcome_unknown" {
		t.Fatalf("results = %+v, want one outcome_unknown", p.Results)
	}
	if strings.Contains(p.Results[0].Detail, "\x1b") {
		t.Errorf("detail holds a raw escape: %q", p.Results[0].Detail)
	}
	if len(p.Results[0].Detail) > 4*1024+200 {
		t.Errorf("detail is %d bytes, want it capped near 4 KiB", len(p.Results[0].Detail))
	}
	saved, err := st.LoadResult("0123456789ab")
	if err != nil || len(saved) != 1 || saved[0].Detail != p.Results[0].Detail {
		t.Errorf("persisted result = %+v, %v, want the same detail", saved, err)
	}
}

// A plan for a context this process did not select is refused before verification
// or the gate: the change would land somewhere else.
func TestApplyRefusesAPlanForAnotherContext(t *testing.T) {
	cfg := testConfig(t)
	st := testStore(t)
	p := approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	other := p
	other.ID = "0123456789ac"
	other.Context = "other"
	if err := plan.Seal(&other); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(other); err != nil {
		t.Fatal(err)
	}
	_, err := executor.ApplyWith(context.Background(), newStub(t), st, other.ID, nil)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ConfigInvalid {
		t.Fatalf("ApplyWith = %v, want config_invalid", err)
	}
}

// A failed verification yields no approval at all: the gate must never see a
// half-built one and accept it.
func TestVerifySignatureErrorNeverYieldsAnApproval(t *testing.T) {
	cfg := testConfig(t)
	st := testStore(t)
	p := approvedPlan(t, cfg, st, false, []string{"tag:a"}, []string{"tag:b"})
	if err := st.SaveSignature(p.ID, []byte("not a signature\n")); err != nil {
		t.Fatal(err)
	}
	approval, err := executor.VerifySignature(context.Background(), st, cfg.Config.Gate, p, time.Now())
	if err == nil {
		t.Fatal("VerifySignature accepted a malformed signature")
	}
	if approval != (plan.Approval{}) {
		t.Errorf("approval = %+v, want the zero value", approval)
	}
}
