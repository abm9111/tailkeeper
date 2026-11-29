//go:build !windows

package executor

import (
	"context"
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
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/plantest"
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// skipAsRoot skips a test whose point is a permission refusal the root user does
// not meet.
func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whose mode denies others")
	}
}

// coverApp is the executor.App these tests run with: the selected context has a
// write provider, and the intent record can be delayed, so a test can change the
// plans directory between the claim and the marker.
type coverApp struct {
	gate       config.Gate
	state      string
	provider   config.Provider
	noProvider bool
	onIntent   func()
}

func (a *coverApp) RecordIntent(plan.Plan, plan.Approval) (plan.IntentRecord, error) {
	if a.onIntent != nil {
		a.onIntent()
	}
	return plan.IntentRecord{Seq: 1, Hash: "sha256:00"}, nil
}
func (a *coverApp) RecordResult(plan.Plan, plan.Approval, plan.Result) error { return nil }
func (a *coverApp) GateConfig() (config.Gate, string)                        { return a.gate, a.state }
func (a *coverApp) WriteProvider() (config.Provider, bool) {
	return a.provider, !a.noProvider
}
func (a *coverApp) ContextName() string { return "p" }

// coverSignedConfig is the configuration the signed-plan tests use: a key of the
// test's own, its allowed_signers file and an audit log beside them.
func coverSignedConfig(t *testing.T) *config.Loaded {
	t.Helper()
	state := t.TempDir()
	key := plantest.NewKeyIn(t, state)
	return &config.Loaded{
		Config: config.Config{
			Audit: config.Audit{File: filepath.Join(state, "audit.jsonl")},
			Contexts: map[string]config.Context{"p": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}},
				},
			}},
			Gate: config.Gate{AllowedSigners: key.Allowed(t, "owner@example.com", signer.NamespacePlan), SSHKeygen: key.Keygen},
		},
		Dirs: config.Dirs{State: state, Logs: state},
	}
}

// coverSignPlan saves and signs a one-step tag plan, as the owner would before a
// child runs it; the intent line is left to the test or to the executor.
func coverSignPlan(t *testing.T, cfg *config.Loaded, st plan.Store, tags []string) plan.Plan {
	t.Helper()
	p := stepFor(t, tags)
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	body, err := SealedBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Keygen{Path: cfg.Config.Gate.SSHKeygen}.Sign(context.Background(), filepath.Join(cfg.Dirs.State, "id_ed25519"), body)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, sig); err != nil {
		t.Fatal(err)
	}
	return p
}

// coverSignedPlan is coverSignPlan with the parent's intent line and marker, as a
// plan a child may run.
func coverSignedPlan(t *testing.T, cfg *config.Loaded, st plan.Store, tags []string) plan.Plan {
	t.Helper()
	p := coverSignPlan(t, cfg, st, tags)
	coverIntentLine(t, cfg, st, p)
	return p
}

// coverIntentLine appends the parent's write_intent line and writes the marker
// that names it.
func coverIntentLine(t *testing.T, cfg *config.Loaded, st plan.Store, p plan.Plan) {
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

// Apply is ApplyWith with the real spawner: an unsigned plan is approval still to
// come, refused before anything is claimed or run.

// coverPackage is the go list pattern this file's tests hold at COVER_PKG_MIN.
const coverPackage = "./internal/executor"

// requireCoverPkgGate fails the test unless `make cover-pkg` runs this package's
// own tests at COVER_PKG_MIN: these tests enforce that gate, so a pass outside it
// would enforce nothing. It is the first line of every new test in this file.
func requireCoverPkgGate(t *testing.T) {
	t.Helper()
	mk, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatalf("cannot read the Makefile: %v", err)
	}
	names, minimum := false, false
	for _, line := range strings.Split(string(mk), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 3 && fields[0] == "COVER_PKGS" && fields[1] == "?=":
			for _, name := range fields[2:] {
				if name == coverPackage {
					names = true
				}
			}
		case len(fields) == 3 && fields[0] == "COVER_PKG_MIN" && fields[1] == "?=" && fields[2] == "95":
			minimum = true
		}
	}
	if !names || !minimum {
		t.Fatalf("`make cover-pkg` does not gate %s at COVER_PKG_MIN 95", coverPackage)
	}
}

func TestApplyRefusesAnUnsignedPlanBeforeSpawning(t *testing.T) {
	requireCoverPkgGate(t)
	cfg := coverSignedConfig(t)
	st := plan.Store{Dir: filepath.Join(cfg.Dirs.State, "plans")}
	p := stepFor(t, []string{"tag:a"})
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	a := &coverApp{gate: cfg.Config.Gate, state: cfg.Dirs.State, provider: *cfg.Config.Contexts["p"].Credentials.Write}
	if _, err := Apply(context.Background(), a, st, p.ID); err == nil {
		t.Fatal("Apply accepted an unsigned plan")
	} else if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ApprovalRequired {
		t.Fatalf("Apply = %v, want approval_required", err)
	}
}

// A plan that cannot be loaded is refused before the context, the claim or the
// intent are looked at.
func TestApplyWithRefusesAPlanItCannotLoad(t *testing.T) {
	requireCoverPkgGate(t)
	st := plan.Store{Dir: filepath.Join(t.TempDir(), "plans")}
	a := &coverApp{provider: config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}}, state: t.TempDir()}
	_, err := ApplyWith(context.Background(), a, st, "0123456789ab", nil)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanInvalid {
		t.Fatalf("ApplyWith = %v, want plan_invalid", err)
	}
}

// A claim that cannot be taken stops the plan before an intent line or a child:
// no marker, no write.
func TestApplyWithStopsWhenTheClaimCannotBeTaken(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	cfg := coverSignedConfig(t)
	st := plan.Store{Dir: filepath.Join(cfg.Dirs.State, "plans")}
	p := coverSignedPlan(t, cfg, st, []string{"tag:a"})
	if err := os.Chmod(st.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(st.Dir, 0o700) })
	a := &coverApp{gate: cfg.Config.Gate, state: cfg.Dirs.State, provider: *cfg.Config.Contexts["p"].Credentials.Write}
	spawned := 0
	_, err := ApplyWith(context.Background(), a, st, p.ID,
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if err == nil {
		t.Fatal("ApplyWith reported a plan it could not claim")
	}
	if spawned != 0 {
		t.Errorf("spawned %d children, want 0", spawned)
	}
}

// A plan claimed but not marked is not run: the intent marker could not be
// written, so the child must never see it.
func TestApplyWithStopsWhenTheIntentMarkerCannotBeWritten(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	cfg := coverSignedConfig(t)
	st := plan.Store{Dir: filepath.Join(cfg.Dirs.State, "plans")}
	p := coverSignPlan(t, cfg, st, []string{"tag:a"})
	a := &coverApp{gate: cfg.Config.Gate, state: cfg.Dirs.State, provider: *cfg.Config.Contexts["p"].Credentials.Write}
	a.onIntent = func() {
		if err := os.Chmod(st.Dir, 0o500); err != nil {
			t.Errorf("chmod: %v", err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(st.Dir, 0o700) })
	spawned := 0
	_, err := ApplyWith(context.Background(), a, st, p.ID,
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			spawned++
			return nil, nil, nil
		})
	if err == nil {
		t.Fatal("ApplyWith reported a plan whose intent marker it could not write")
	}
	if spawned != 0 {
		t.Errorf("spawned %d children with no intent marker, want 0", spawned)
	}
}

// A spawner that fails without a tkerr code is reported as the child not running,
// not as an outcome unknown: no request was sent, and the result says so.
func TestApplyWithReportsASpawnFailureThatIsNotATkerrError(t *testing.T) {
	requireCoverPkgGate(t)
	cfg := coverSignedConfig(t)
	st := plan.Store{Dir: filepath.Join(cfg.Dirs.State, "plans")}
	p := coverSignedPlan(t, cfg, st, []string{"tag:a"})
	a := &coverApp{gate: cfg.Config.Gate, state: cfg.Dirs.State, provider: *cfg.Config.Contexts["p"].Credentials.Write}
	got, err := ApplyWith(context.Background(), a, st, p.ID,
		func(context.Context, []string, string, []string) ([]byte, []byte, error) {
			return nil, nil, errors.New("the wrapper is not executable")
		})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.UpstreamUnavailable {
		t.Fatalf("ApplyWith = %v, want upstream_unavailable", err)
	}
	if len(got.Results) != 1 || got.Results[0].Status != plan.StatusFailed {
		t.Fatalf("results = %+v, want one failed result", got.Results)
	}
	if !strings.Contains(got.Results[0].Detail, string(tkerr.UpstreamUnavailable)) {
		t.Errorf("detail = %q, want the code that says the child did not run", got.Results[0].Detail)
	}
}

// An error raised after the write keeps what the child reported, detail included,
// so a caller that shows only the error says whether the change landed.
func TestWithResultsKeepsTheResultDetail(t *testing.T) {
	requireCoverPkgGate(t)
	p := plan.Plan{ID: "0123456789ab", Results: []plan.Result{{Step: 0, Status: plan.StatusOutcomeUnknown,
		Detail: "the read-back failed (upstream_unavailable)"}}}
	base := tkerr.New(tkerr.AuditUnavailable, "the result line could not be written", "")
	got := WithResults(base, p)
	e := tkerr.From(got)
	if !strings.Contains(e.Message, "outcome_unknown") || !strings.Contains(e.Message, "the read-back failed") {
		t.Errorf("message = %q, want the status and the result's detail", e.Message)
	}
}

// A child that reports no detail takes its standard error as one; a child that
// reports one keeps both.
func TestResultFromChildKeepsTheChildsDetailAndStderr(t *testing.T) {
	requireCoverPkgGate(t)
	if got := resultFromChild([]byte(`{"step":0,"status":"failed"}`+"\n"), []byte("why it failed\n")); got.Detail != "why it failed" {
		t.Errorf("detail = %q, want the child's standard error", got.Detail)
	}
	got := resultFromChild([]byte(`{"step":0,"status":"failed","detail":"the API refused"}`+"\n"), []byte("why"))
	if got.Detail != "the API refused: why" {
		t.Errorf("detail = %q, want the child's detail and the standard error", got.Detail)
	}
}

// spawnChild is the only place that builds the child's argv, and it refuses a
// context with no write provider rather than starting a child that cannot write.
func TestSpawnChildRefusesAContextWithNoWriteProvider(t *testing.T) {
	requireCoverPkgGate(t)
	a := &coverApp{noProvider: true}
	ran := false
	_, _, err := spawnChild(context.Background(), a, func(context.Context, []string, string, []string) ([]byte, []byte, error) {
		ran = true
		return nil, nil, nil
	}, "0123456789ab")
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.CredentialClassDisabled {
		t.Fatalf("spawnChild = %v, want credential_class_disabled", err)
	}
	if ran {
		t.Error("a child was spawned without a write provider")
	}
}

// A child that cannot be started says the plan did not run: the failure is
// upstream_unavailable, not an empty result.
func TestExecSpawnerReportsAChildItCannotStart(t *testing.T) {
	requireCoverPkgGate(t)
	_, _, err := execSpawner(context.Background(), nil, filepath.Join(t.TempDir(), "missing-self"), nil)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.UpstreamUnavailable {
		t.Fatalf("execSpawner = %v, want upstream_unavailable", err)
	}
}

// A buffer with no room keeps nothing and counts every byte it dropped: a child
// that floods its output must not make the parent hold it.
func TestCappedBufferWithNoRoomKeepsNothing(t *testing.T) {
	requireCoverPkgGate(t)
	b := &cappedBuffer{max: -1}
	if n, err := b.Write([]byte("ab")); n != 2 || err != nil {
		t.Fatalf("Write = %d, %v, want the whole length and no error", n, err)
	}
	if len(b.Bytes()) != 0 || !b.Truncated() || b.Overflow() != 2 {
		t.Errorf("kept %q, truncated %t, overflow %d, want nothing kept and 2 dropped", b.Bytes(), b.Truncated(), b.Overflow())
	}
}

// The child's result is its last non-empty line, and a child that wrote only
// blank lines has no result at all.
func TestLastJSONLineSkipsBlankLines(t *testing.T) {
	requireCoverPkgGate(t)
	if got := lastJSONLine([]byte("\n\n")); got != nil {
		t.Errorf("lastJSONLine of blank output = %q, want nil", got)
	}
	if got := lastJSONLine([]byte("a wrapper banner\n{\"status\":\"applied\"}\n\n")); string(got) != `{"status":"applied"}` {
		t.Errorf("lastJSONLine = %q, want the result line after the banner", got)
	}
}

// The child refuses to run with no configuration loaded or a plan it cannot read:
// it never guesses at what it was asked to do.
func TestRunChildRefusesNoConfigurationAndAnUnreadablePlan(t *testing.T) {
	requireCoverPkgGate(t)
	st := plan.Store{Dir: filepath.Join(t.TempDir(), "plans")}
	r := RunChildWith(context.Background(), nil, st, "0123456789ab", writeEnv, api.Options{})
	if r.Status != plan.StatusFailed || !strings.Contains(r.Detail, "no configuration") {
		t.Errorf("result with no configuration = %+v, want failed naming the missing configuration", r)
	}
	cfg := writeConfig(t)
	r = RunChildWith(context.Background(), cfg, st, "0123456789ab", writeEnv, api.Options{})
	if r.Status != plan.StatusFailed || r.Detail != string(tkerr.PlanInvalid) {
		t.Errorf("result for an unreadable plan = %+v, want failed plan_invalid", r)
	}
}

// appendDetail joins its note after the detail it already has, and sanitizes what
// it writes.
func TestAppendDetailJoinsAndSanitizesNotes(t *testing.T) {
	requireCoverPkgGate(t)
	if got := appendDetail("", "the result line failed"); got != "the result line failed" {
		t.Errorf("appendDetail with no detail = %q", got)
	}
	if got := appendDetail("the API refused", "the result line failed"); got != "the API refused: the result line failed" {
		t.Errorf("appendDetail = %q, want the note after the detail", got)
	}
	if got := appendDetail("bad \x1b[31mred", "note"); strings.Contains(got, "\x1b") {
		t.Errorf("appendDetail left a raw escape: %q", got)
	}
}

// The child runs only the one-step tag plan this slice knows, with a write
// provider, scopes and a target it can read: anything else is refused before the
// API is asked.
func TestRunStepRefusesPlansItCannotRun(t *testing.T) {
	requireCoverPkgGate(t)
	cases := []struct {
		name  string
		cfg   func(*testing.T) *config.Loaded
		plan  func(*testing.T) plan.Plan
		want  string
		label string
	}{
		{
			name: "no steps", cfg: writeConfig,
			plan: func(t *testing.T) plan.Plan { p := stepFor(t, []string{"tag:a"}); p.Steps = nil; return p },
			want: "one step",
		},
		{
			name: "not a tag request", cfg: writeConfig,
			plan: func(t *testing.T) plan.Plan {
				p := stepFor(t, []string{"tag:a"})
				p.Steps[0].Args = json.RawMessage(`{"device":""}`)
				return p
			},
			want: "not a tag request",
		},
		{
			name: "wrong tool", cfg: writeConfig,
			plan: func(t *testing.T) plan.Plan {
				p := stepFor(t, []string{"tag:a"})
				p.Steps[0].Tool = "device_rename"
				return p
			},
			want: string(tkerr.PlanInvalid),
		},
		{
			name: "unknown context",
			cfg: func(t *testing.T) *config.Loaded {
				c := writeConfig(t)
				c.Config.Contexts = map[string]config.Context{}
				return c
			},
			plan: func(t *testing.T) plan.Plan { return stepFor(t, []string{"tag:a"}) },
			want: string(tkerr.ConfigInvalid),
		},
		{
			name: "no write credential",
			cfg: func(t *testing.T) *config.Loaded {
				c := writeConfig(t)
				c.Config.Contexts["p"] = config.Context{TailnetID: apitest.Tailnet}
				return c
			},
			plan: func(t *testing.T) plan.Plan { return stepFor(t, []string{"tag:a"}) },
			want: string(tkerr.CredentialClassDisabled),
		},
		{
			name: "no scopes", cfg: writeConfig,
			plan: func(t *testing.T) plan.Plan {
				p := stepFor(t, []string{"tag:a"})
				p.Steps[0].Scopes = nil
				return p
			},
			want: string(tkerr.Internal),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := writeFake(t, []string{"tag:a"})
			r := runStep(context.Background(), c.cfg(t), c.plan(t), writeEnv, writeOptions(f))
			if r.Status != plan.StatusFailed || !strings.Contains(r.Detail, c.want) {
				t.Fatalf("result = %+v, want failed containing %q", r, c.want)
			}
			if len(f.Writes()) != 0 {
				t.Errorf("%d writes, want 0", len(f.Writes()))
			}
		})
	}
	t.Run("target unreadable", func(t *testing.T) {
		f := writeFake(t, []string{"tag:a"})
		f.JSON("GET", api.Path("device/%s", unixDevice), 500, `{"message":"temporarily unavailable"}`)
		r := runStep(context.Background(), writeConfig(t), stepFor(t, []string{"tag:a"}), writeEnv, writeOptions(f))
		if r.Status != plan.StatusFailed || r.Detail != string(tkerr.UpstreamUnavailable) {
			t.Fatalf("result = %+v, want failed upstream_unavailable", r)
		}
		if len(f.Writes()) != 0 {
			t.Errorf("%d writes, want 0", len(f.Writes()))
		}
	})
}

// A write the API refuses is named by its code: a target that vanished is
// target_gone, and any other refusal keeps the code the API's answer carries.
func TestWriteFailureNamesAVanishedTargetAndARefusal(t *testing.T) {
	requireCoverPkgGate(t)
	cases := map[string]struct {
		status int
		want   string
	}{
		"vanished": {404, string(tkerr.TargetGone)},
		"refused":  {400, string(tkerr.ValidationFailed)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := writeFake(t, []string{"tag:a"})
			f.JSON("POST", api.Path("device/%s/tags", unixDevice), c.status, `{"message":"no"}`)
			r := runStep(context.Background(), writeConfig(t), stepFor(t, []string{"tag:a"}), writeEnv, writeOptions(f))
			if r.Status != plan.StatusFailed || r.Detail != c.want {
				t.Fatalf("result = %+v, want failed %s", r, c.want)
			}
		})
	}
}

// The precondition hash refuses a tag list it cannot encode, rather than writing
// with a hash of something else.
func TestProjectionRefusesATagListItCannotEncode(t *testing.T) {
	requireCoverPkgGate(t)
	if _, err := projection([]string{"\xff"}); err == nil {
		t.Error("projection accepted a tag that is not UTF-8")
	} else if e, ok := tkerr.As(err); !ok || e.Code != tkerr.Internal {
		t.Errorf("projection = %v, want internal", err)
	}
}

// A signature file that cannot be read is reported as it is; a missing one is
// approval still to come, tested elsewhere.
func TestVerifySignatureReportsASignaturePathItCannotRead(t *testing.T) {
	requireCoverPkgGate(t)
	st := plan.Store{Dir: filepath.Join(t.TempDir(), "plans")}
	p := stepFor(t, []string{"tag:a"})
	if err := os.MkdirAll(st.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(st.Dir, p.ID+".json.sig"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySignature(context.Background(), st, config.Gate{}, p, time.Now()); err == nil {
		t.Error("VerifySignature accepted a directory as the signature file")
	}
}

// The signer list is a gate setting: without one no signature can be verified, and
// a list that does not parse is refused as unsafe.
func TestVerifySignatureRequiresAReadableSignerList(t *testing.T) {
	requireCoverPkgGate(t)
	st := plan.Store{Dir: filepath.Join(t.TempDir(), "plans")}
	p := stepFor(t, []string{"tag:a"})
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, []byte("signature")); err != nil {
		t.Fatal(err)
	}
	_, err := VerifySignature(context.Background(), st, config.Gate{}, p, time.Now())
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ConfigUnsafe {
		t.Fatalf("VerifySignature without allowed_signers = %v, want config_unsafe", err)
	}
	bad := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(bad, []byte("owner@example.com ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = VerifySignature(context.Background(), st, config.Gate{AllowedSigners: bad}, p, time.Now())
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ConfigUnsafe {
		t.Fatalf("VerifySignature with a line without namespaces = %v, want config_unsafe", err)
	}
}

// The bytes a signature covers are produced before ssh-keygen runs: a plan whose
// text cannot be canonical is refused, and so is a plan SealedBytes cannot encode.
func TestVerifySignatureRefusesAPlanItCannotEncode(t *testing.T) {
	requireCoverPkgGate(t)
	state := t.TempDir()
	key := plantest.NewKeyIn(t, state)
	allowed := key.Allowed(t, "owner@example.com", signer.NamespacePlan)
	st := plan.Store{Dir: filepath.Join(state, "plans")}
	p := stepFor(t, []string{"tag:a"})
	p.Steps[0].Summary = "\xff"
	if err := plan.Seal(&p); err != nil {
		// Seal refuses the plan itself; a plan a caller hands in unsealed is what
		// VerifySignature re-encodes, so cover both.
		t.Logf("Seal refused the plan: %v", err)
	}
	if err := st.SaveSignature(p.ID, []byte("signature")); err != nil {
		t.Fatal(err)
	}
	_, err := VerifySignature(context.Background(), st, config.Gate{AllowedSigners: allowed, SSHKeygen: key.Keygen}, p, time.Now())
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanInvalid {
		t.Fatalf("VerifySignature = %v, want plan_invalid", err)
	}
	if _, err := SealedBytes(p); err == nil {
		t.Error("SealedBytes encoded a plan it cannot encode")
	} else if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanInvalid {
		t.Errorf("SealedBytes = %v, want plan_invalid", err)
	}
}

// A signer list with no key for the plan namespace approves nothing, and a
// signature no listed key made is reported as the signature error it is.
func TestVerifySignatureReportsWhatTheSignerListSays(t *testing.T) {
	requireCoverPkgGate(t)
	state := t.TempDir()
	signerKey := plantest.NewKeyIn(t, state)
	signerAllowed := signerKey.Allowed(t, "owner@example.com", "tailkeeper-policy")
	st := plan.Store{Dir: filepath.Join(state, "plans")}
	p := stepFor(t, []string{"tag:a"})
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, []byte("signature")); err != nil {
		t.Fatal(err)
	}
	_, err := VerifySignature(context.Background(), st, config.Gate{AllowedSigners: signerAllowed, SSHKeygen: signerKey.Keygen}, p, time.Now())
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ConfigUnsafe || !strings.Contains(e.Message, "no key for the plan namespace") {
		t.Fatalf("VerifySignature with only a policy signer = %v, want config_unsafe naming the missing plan signer", err)
	}

	other := plantest.NewKey(t)
	otherAllowed := other.Allowed(t, "owner@example.com", signer.NamespacePlan)
	body, err := SealedBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Keygen{Path: signerKey.Keygen}.Sign(context.Background(), signerKey.Path, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, sig); err != nil {
		t.Fatal(err)
	}
	_, err = VerifySignature(context.Background(), st, config.Gate{AllowedSigners: otherAllowed, SSHKeygen: other.Keygen}, p, time.Now())
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.SignatureRequired {
		t.Fatalf("VerifySignature with a signature by another key = %v, want signature_required", err)
	}
}

// A child whose intent line cannot be recorded sends nothing: the plan's metadata
// holds a credential shape, the tripwire refuses the line, and the write is lost.
func TestChildSendsNothingWhenItsIntentLineIsWithheld(t *testing.T) {
	requireCoverPkgGate(t)
	f := writeFake(t, []string{"tag:a"})
	cfg := coverSignedConfig(t)
	st := plan.Store{Dir: filepath.Join(cfg.Dirs.State, "plans")}
	p := stepFor(t, []string{"tag:a"})
	p.TailnetID = "tskey-api-cover"
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	body, err := SealedBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Keygen{Path: cfg.Config.Gate.SSHKeygen}.Sign(context.Background(), filepath.Join(cfg.Dirs.State, "id_ed25519"), body)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, sig); err != nil {
		t.Fatal(err)
	}
	coverIntentLine(t, cfg, st, p)
	r := RunChildWith(context.Background(), cfg, st, p.ID, writeEnv, writeOptions(f))
	if r.Status != plan.StatusFailed || r.Detail != string(tkerr.OutputWithheld) {
		t.Fatalf("result = %+v, want failed output_withheld", r)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0: no line, no request", len(f.Writes()))
	}
}

// The result line is written after the write; when the log refuses it, the result
// says the change landed but the record did not.
func TestChildReportsAResultLineItCouldNotWrite(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	f := writeFake(t, []string{"tag:a"})
	cfg := coverSignedConfig(t)
	st := plan.Store{Dir: filepath.Join(cfg.Dirs.State, "plans")}
	p := coverSignedPlan(t, cfg, st, []string{"tag:a"})
	f.Handle("POST", api.Path("device/%s/tags", unixDevice), func(w http.ResponseWriter, r *http.Request) {
		f.SetDevice(unixDevice, []string{"tag:b"})
		if err := os.Chmod(cfg.AuditPath(), 0o400); err != nil {
			t.Errorf("chmod: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfg.AuditPath(), 0o600) })
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + unixDevice + `","tags":["tag:b"]}`))
	})
	r := RunChildWith(context.Background(), cfg, st, p.ID, writeEnv, writeOptions(f))
	if r.Status != plan.StatusApplied {
		t.Fatalf("result = %+v, want applied", r)
	}
	if !strings.Contains(r.Detail, "could not record its result") || !strings.Contains(r.Detail, string(tkerr.AuditUnavailable)) {
		t.Errorf("detail = %q, want it to say the result line was not recorded", r.Detail)
	}
}

// The process-group kill is a no-op with no process, and falls back to the one
// process when the group is already gone.
func TestKillProcessGroupHandlesAnExitedChild(t *testing.T) {
	requireCoverPkgGate(t)
	if err := killProcessGroup(&exec.Cmd{}); err != nil {
		t.Errorf("killProcessGroup with no process = %v, want nil", err)
	}
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	setProcessGroup(cmd)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if err := killProcessGroup(cmd); err == nil {
		t.Error("killProcessGroup of an exited child = nil, want the fallback's error")
	}
}
