//go:build !windows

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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/plantest"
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
	state := t.TempDir()
	key := plantest.NewKeyIn(t, state)
	allowed := key.Allowed(t, "owner@example.com", signer.NamespacePlan)
	return &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"p": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}},
				},
			}},
			Gate: config.Gate{AllowedSigners: allowed, SSHKeygen: key.Keygen},
		},
		Dirs: config.Dirs{State: state, Logs: state},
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
	sig, err := signer.Keygen{Path: cfg.Config.Gate.SSHKeygen}.Sign(context.Background(), filepath.Join(cfg.Dirs.State, "id_ed25519"), data)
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
		log, err := audit.Open(cfg.AuditPath(), nil)
		if err != nil {
			t.Fatal(err)
		}
		seq, hash, err := log.AppendRecord("write_intent", map[string]any{"plan": p.ID, "digest": p.Digest})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.MarkIntent(p.ID, plan.IntentRecord{Seq: seq, Hash: hash}); err != nil {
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

// stubApp is the executor.App the parent tests use. A log, when set, receives the
// intent line the child looks for, exactly as app.App's does.
type stubApp struct {
	intents, results int
	intentErr        error
	provider         config.Provider
	noProvider       bool
	gate             config.Gate
	state            string
	log              *audit.Log
	approvals        []plan.Approval
	recorded         []plan.Result
}

func (s *stubApp) RecordIntent(p plan.Plan, a plan.Approval) (plan.IntentRecord, error) {
	s.intents++
	s.approvals = append(s.approvals, a)
	if s.intentErr != nil {
		return plan.IntentRecord{}, s.intentErr
	}
	if s.log == nil {
		return plan.IntentRecord{}, nil
	}
	seq, hash, err := s.log.AppendRecord("write_intent", map[string]any{"plan": p.ID, "digest": p.Digest})
	return plan.IntentRecord{Seq: seq, Hash: hash}, err
}
func (s *stubApp) RecordResult(p plan.Plan, a plan.Approval, r plan.Result) error {
	s.results++
	s.approvals = append(s.approvals, a)
	s.recorded = append(s.recorded, r)
	return nil
}
func (s *stubApp) GateConfig() (config.Gate, string) { return s.gate, s.state }
func (s *stubApp) WriteProvider() (config.Provider, bool) {
	return s.provider, !s.noProvider
}
func (s *stubApp) ContextName() string { return "p" }

func newStub(t *testing.T, cfg *config.Loaded) *stubApp {
	t.Helper()
	s := &stubApp{provider: config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}}, state: t.TempDir()}
	if cfg != nil {
		s.state, s.gate = cfg.Dirs.State, cfg.Config.Gate
		log, err := audit.Open(cfg.AuditPath(), nil)
		if err != nil {
			t.Fatal(err)
		}
		s.log = log
	}
	return s
}

func TestApplyRefusesUnsignedPlan(t *testing.T) {
	st := testStore(t)
	approvedPlan(t, nil, st, false, []string{"tag:a"}, []string{"tag:b"})
	spawned := 0
	a := newStub(t, nil)
	_, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab",
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ApprovalRequired {
		t.Fatalf("err = %v, want approval_required", err)
	}
	if spawned != 0 {
		t.Errorf("spawned %d children, want 0", spawned)
	}
	if a.intents != 0 {
		t.Errorf("RecordIntent was called %d times for an unsigned plan", a.intents)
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
	a := newStub(t, cfg)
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
	if form.Has("tags") {
		t.Errorf("token tags = %q, want absent: passing target tags replaces the client's own owner tag", form.Get("tags"))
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
	a := newStub(t, cfg)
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
	a := newStub(t, cfg)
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
	a := newStub(t, cfg)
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
	_, err := executor.ApplyWith(context.Background(), newStub(t, nil), st, other.ID, nil)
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

// childOutputEnv runs the child in process with a provider environment of its own,
// so a test can make the child's credential resolution fail.
func childOutputEnv(ctx context.Context, cfg *config.Loaded, st plan.Store, id string, getenv func(string) string, f *apitest.Fake) []byte {
	r := executor.RunChildWith(ctx, cfg, st, id, getenv, options(f))
	b, _ := json.Marshal(r)
	return append(b, '\n')
}

// intentLine appends the parent's write_intent line and writes the marker that names
// it, as the executor does before it spawns the child.
func intentLine(t *testing.T, cfg *config.Loaded, st plan.Store, p plan.Plan) {
	t.Helper()
	log, err := audit.Open(cfg.AuditPath(), nil)
	if err != nil {
		t.Fatal(err)
	}
	seq, hash, err := log.AppendRecord("write_intent", map[string]any{"plan": p.ID, "digest": p.Digest})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntent(p.ID, plan.IntentRecord{Seq: seq, Hash: hash}); err != nil {
		t.Fatal(err)
	}
}

// logHasChildEvent reports, without failing the test, whether the log holds a line
// of this event from the child. It runs inside an HTTP handler, where t.FailNow
// would end the wrong goroutine.
func logHasChildEvent(path, event string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.Contains(line, `"source":"child"`) && strings.Contains(line, `"event":"`+event+`"`) {
			return true
		}
	}
	return false
}

// A marker that names no matching write_intent line is refused before anything is
// sent: a hand-written marker cannot make the child write a plan.
func TestChildRefusesAForgedIntentMarker(t *testing.T) {
	for name, marker := range map[string]func(t *testing.T, cfg *config.Loaded, p plan.Plan) plan.IntentRecord{
		"no such line": func(t *testing.T, cfg *config.Loaded, p plan.Plan) plan.IntentRecord {
			return plan.IntentRecord{Seq: 99, Hash: "sha256:" + strings.Repeat("0", 64)}
		},
		"another plan's line": func(t *testing.T, cfg *config.Loaded, p plan.Plan) plan.IntentRecord {
			log, err := audit.Open(cfg.AuditPath(), nil)
			if err != nil {
				t.Fatal(err)
			}
			seq, hash, err := log.AppendRecord("write_intent", map[string]any{"plan": "ffffffffffff", "digest": "sha256:other"})
			if err != nil {
				t.Fatal(err)
			}
			return plan.IntentRecord{Seq: seq, Hash: hash}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := apitest.New(t)
			f.Scope = "devices:core"
			f.SetDevice(childDevice, []string{"tag:a"})
			cfg := testConfig(t)
			st := testStore(t)
			p := approvedPlan(t, cfg, st, false, []string{"tag:a"}, []string{"tag:b"})
			signPlan(t, cfg, st, p.ID)
			if err := st.MarkIntent(p.ID, marker(t, cfg, p)); err != nil {
				t.Fatal(err)
			}
			r := executor.RunChildWith(context.Background(), cfg, st, p.ID, writeEnv, options(f))
			if r.Status != "failed" || r.Detail != string(tkerr.PlanInvalid) {
				t.Fatalf("result = %+v, want failed plan_invalid", r)
			}
			if len(f.Writes()) != 0 {
				t.Errorf("%d writes, want 0", len(f.Writes()))
			}
		})
	}
}

// The child records its own intent before the request and its own result after,
// with the source "child", so the write has a record even if the parent dies. The
// intent line is in the log when the API request arrives.
func TestChildWritesItsOwnAuditLines(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	p := approvedPlan(t, cfg, st, false, []string{"tag:a"}, []string{"tag:b"})
	signPlan(t, cfg, st, p.ID)
	intentLine(t, cfg, st, p)

	intentBefore := false
	f.Handle("POST", api.Path("device/%s/tags", childDevice), func(w http.ResponseWriter, _ *http.Request) {
		intentBefore = logHasChildEvent(cfg.AuditPath(), "write_intent")
		f.SetDevice(childDevice, []string{"tag:b"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + childDevice + `","tags":["tag:b"]}`))
	})
	r := executor.RunChildWith(context.Background(), cfg, st, p.ID, writeEnv, options(f))
	if r.Status != "applied" {
		t.Fatalf("result = %+v, want applied", r)
	}
	if !intentBefore {
		t.Error("the API request arrived before the child's write_intent line")
	}
	for _, event := range []string{"write_intent", "write_result"} {
		if !logHasChildEvent(cfg.AuditPath(), event) {
			t.Errorf("the audit log holds no child %s line", event)
		}
	}
}

// The child verifies the signature and re-checks the gate before it takes the
// single-use run marker: an unsigned plan must not burn the plan's one run.
func TestUnsignedChildRunLeavesNoRunMarker(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	p := approvedPlan(t, cfg, st, false, []string{"tag:a"}, []string{"tag:b"})
	intentLine(t, cfg, st, p)
	r := executor.RunChildWith(context.Background(), cfg, st, p.ID, writeEnv, options(f))
	if r.Status != "failed" || r.Detail != string(tkerr.ApprovalRequired) {
		t.Fatalf("result = %+v, want failed approval_required", r)
	}
	if _, err := os.Stat(filepath.Join(st.Dir, p.ID+".ran")); err == nil {
		t.Error("the unsigned child took the run marker before it verified the signature")
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0", len(f.Writes()))
	}
}

// The checks before RecordIntent are ordered: a used plan and a missing write
// provider are refused without an audit line, an intent marker or a spawn.
func TestApplyRefusesAUsedPlanBeforeRecordingAnIntent(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t, cfg)
	spawn := func(ctx context.Context, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		return childOutput(ctx, cfg, st, "0123456789ab", f), nil, nil
	}
	if _, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab", spawn); err != nil {
		t.Fatalf("first ApplyWith: %v", err)
	}
	a.intents, a.results, a.recorded = 0, 0, nil
	_, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab", spawn)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanUsed {
		t.Fatalf("second ApplyWith = %v, want plan_used", err)
	}
	if a.intents != 0 || a.results != 0 {
		t.Errorf("a used plan was recorded again: %d intents, %d results", a.intents, a.results)
	}
}

func TestApplyChecksTheWriteProviderBeforeRecordingAnIntent(t *testing.T) {
	cfg := testConfig(t)
	st := testStore(t)
	p := approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t, cfg)
	a.noProvider = true
	spawned := 0
	_, err := executor.ApplyWith(context.Background(), a, st, p.ID,
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.CredentialClassDisabled {
		t.Fatalf("ApplyWith = %v, want credential_class_disabled", err)
	}
	if a.intents != 0 || spawned != 0 {
		t.Errorf("a plan without a write provider was recorded or spawned: %d intents, %d spawns", a.intents, spawned)
	}
	if st.Used(p.ID) {
		t.Error("a plan without a write provider was marked used")
	}
}

// The gate is re-checked before the intent is recorded: a kill switch that is on
// when apply runs stops the plan without an audit line, a marker or a spawn.
func TestApplyRefusesAGateFailureBeforeRecordingAnIntent(t *testing.T) {
	cfg := testConfig(t)
	st := testStore(t)
	p := approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	a := newStub(t, cfg)
	if err := os.WriteFile(gate.KillSwitchPath(cfg.Dirs.State), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	spawned := 0
	_, err := executor.ApplyWith(context.Background(), a, st, p.ID,
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.KillSwitch {
		t.Fatalf("ApplyWith = %v, want kill_switch", err)
	}
	if a.intents != 0 || spawned != 0 || st.Used(p.ID) {
		t.Errorf("a plan the gate refused was recorded, spawned or used: %d intents, %d spawns, used %t",
			a.intents, spawned, st.Used(p.ID))
	}
}

// After the plan is marked used, every failure still records and persists an
// outcome: a spawn failure, a child that cannot resolve its credential, output
// that is not a result, and a result that cannot be saved. The last one still
// writes the result line to the audit log.
func TestApplyRecordsAnOutcomeOnEveryFailureAfterMarkUsed(t *testing.T) {
	applied := []byte(`{"step":0,"status":"applied","http_status":200}` + "\n")
	cases := []struct {
		name       string
		spawn      func(context.Context, *config.Loaded, plan.Store, *apitest.Fake) ([]byte, []byte, error)
		prepare    func(*testing.T, plan.Store)
		wantStatus string
		wantDetail string
		wantErr    bool
		wantSaved  bool
	}{
		{
			name: "spawn failure",
			spawn: func(context.Context, *config.Loaded, plan.Store, *apitest.Fake) ([]byte, []byte, error) {
				return nil, nil, tkerr.New(tkerr.CredentialUnavailable, "the wrapper is missing", "")
			},
			wantStatus: "failed", wantDetail: string(tkerr.CredentialUnavailable), wantErr: true, wantSaved: true,
		},
		{
			name: "provider failure",
			spawn: func(ctx context.Context, cfg *config.Loaded, st plan.Store, f *apitest.Fake) ([]byte, []byte, error) {
				return childOutputEnv(ctx, cfg, st, "0123456789ab", func(string) string { return "" }, f), nil, nil
			},
			wantStatus: "failed", wantDetail: string(tkerr.CredentialUnavailable), wantSaved: true,
		},
		{
			name: "unparsable output",
			spawn: func(context.Context, *config.Loaded, plan.Store, *apitest.Fake) ([]byte, []byte, error) {
				return []byte("not a result\n"), nil, nil
			},
			wantStatus: "outcome_unknown", wantDetail: "the child did not report a result", wantSaved: true,
		},
		{
			name: "save failure",
			spawn: func(context.Context, *config.Loaded, plan.Store, *apitest.Fake) ([]byte, []byte, error) {
				return applied, nil, nil
			},
			prepare: func(t *testing.T, st plan.Store) {
				t.Helper()
				dir := filepath.Join(st.Dir, "0123456789ab.result.json")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "keep"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantStatus: "applied", wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := apitest.New(t)
			f.Scope = "devices:core"
			f.SetDevice(childDevice, []string{"tag:a"})
			cfg := testConfig(t)
			st := testStore(t)
			approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
			if c.prepare != nil {
				c.prepare(t, st)
			}
			a := newStub(t, cfg)
			p, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab",
				func(ctx context.Context, _ []string, _ string, _ []string) ([]byte, []byte, error) {
					return c.spawn(ctx, cfg, st, f)
				})
			if (err != nil) != c.wantErr {
				t.Fatalf("ApplyWith error = %v, want error %t", err, c.wantErr)
			}
			if a.results != 1 || len(a.recorded) != 1 {
				t.Fatalf("%d results recorded (%+v), want exactly 1", a.results, a.recorded)
			}
			if got := a.recorded[0]; got.Status != c.wantStatus || !strings.Contains(got.Detail, c.wantDetail) {
				t.Errorf("recorded result = %+v, want %s containing %q", got, c.wantStatus, c.wantDetail)
			}
			if len(p.Results) != 1 || p.Results[0].Status != c.wantStatus {
				t.Errorf("returned results = %+v", p.Results)
			}
			if _, lerr := st.LoadResult("0123456789ab"); (lerr == nil) != c.wantSaved {
				t.Errorf("LoadResult error = %v, want saved %t", lerr, c.wantSaved)
			}
		})
	}
}

// The signer list decides who may approve a write, so it is read the way doctor
// reads it: a file group or others can write is refused, whatever it lists.
func TestApplyRefusesAnAllowedSignersFileOthersCanWrite(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(childDevice, []string{"tag:a"})
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	if err := os.Chmod(cfg.Config.Gate.AllowedSigners, 0o666); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(cfg.Config.Gate.AllowedSigners, 0o600) }()
	a := newStub(t, cfg)
	spawned := 0
	_, err := executor.ApplyWith(context.Background(), a, st, "0123456789ab",
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ConfigUnsafe {
		t.Fatalf("err = %v, want config_unsafe for a signer list others can write", err)
	}
	if spawned != 0 {
		t.Errorf("spawned %d children, want 0", spawned)
	}
}

// A plan a person denied is refused on the SSH route too, before the signature beside it
// is read: the signature does not undo the deny, the owner makes a new plan.
func TestSSHRouteRefusesADeniedPlan(t *testing.T) {
	cfg := testConfig(t)
	st := testStore(t)
	approvedPlan(t, cfg, st, true, []string{"tag:a"}, []string{"tag:b"})
	if err := st.MarkDenied(touchIDPlanID); err != nil {
		t.Fatal(err)
	}
	a := newStub(t, cfg)
	spawned := 0
	_, err := executor.ApplyWith(context.Background(), a, st, touchIDPlanID,
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ApprovalDenied {
		t.Fatalf("err = %v, want approval_denied", err)
	}
	if spawned != 0 || a.intents != 0 {
		t.Errorf("spawned %d children and recorded %d intents for a denied plan, want none", spawned, a.intents)
	}
	if st.Used(touchIDPlanID) {
		t.Error("the refusal claimed the plan")
	}
}

// A denied plan with no signature is approval_denied, not approval_required: the
// refusal comes before the signature check, so the answer does not invite a signature.
func TestApplyWithRefusesADeniedPlanBeforeTheSignatureCheck(t *testing.T) {
	st := testStore(t)
	approvedPlan(t, nil, st, false, []string{"tag:a"}, []string{"tag:b"})
	if err := st.MarkDenied(touchIDPlanID); err != nil {
		t.Fatal(err)
	}
	a := newStub(t, nil)
	spawned := 0
	_, err := executor.ApplyWith(context.Background(), a, st, touchIDPlanID,
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ApprovalDenied {
		t.Fatalf("err = %v, want approval_denied", err)
	}
	if !strings.Contains(err.Error(), "make a new plan") {
		t.Errorf("err = %v, want it to say to make a new plan", err)
	}
	if spawned != 0 || a.intents != 0 {
		t.Errorf("spawned %d children and recorded %d intents, want none", spawned, a.intents)
	}
}
