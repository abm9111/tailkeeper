//go:build !windows

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/plantest"
	"github.com/abm9111/tailkeeper/internal/safefile"
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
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
		Config: config.Config{
			Contexts: map[string]config.Context{"test": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}},
				},
			}},
			Gate: config.Gate{PlansDir: plansDir},
		},
		Dirs: config.Dirs{State: state, Logs: state},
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

// The whole plan is rendered, and its tailnet is masked in JSON as doctor masks
// it: a plan is not a place a tailnet ID spreads from.
func TestPlanShowRendersTheWholePlanAndMasksTheTailnet(t *testing.T) {
	h, _, p := planHarness(t, false)
	if code := h.run("plan", "show", "--json", p.ID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	out := h.out.String()
	var v planView
	if err := json.Unmarshal(h.out.Bytes(), &v); err != nil {
		t.Fatalf("plan show --json: %v\n%s", err, out)
	}
	if v.TailnetID != "T123…" || v.Requester != "cli/tailkeeper" || v.Created != p.Created.UTC().Format(time.RFC3339) {
		t.Errorf("plan view = tailnet %q, requester %q, created %q", v.TailnetID, v.Requester, v.Created)
	}
	if len(v.Steps) != 1 {
		t.Fatalf("steps = %+v", v.Steps)
	}
	step := v.Steps[0]
	if step.Credential != "write" || step.Device != "nAAAA11CNTRL" || step.Precondition != "projection sha256:00" {
		t.Errorf("step = %+v", step)
	}
	if strings.Join(step.CurrentTags, ",") != "tag:old" || strings.Join(step.NewTags, ",") != "tag:new" {
		t.Errorf("tags = %v -> %v", step.CurrentTags, step.NewTags)
	}
	if len(step.Scopes) != 1 || step.Scopes[0] != "devices:core" {
		t.Errorf("scopes = %v", step.Scopes)
	}
	if strings.Contains(out, apitest.Tailnet) {
		t.Errorf("plan show --json printed the whole tailnet ID:\n%s", out)
	}
	h.out.Reset()
	if code := h.run("plan", "show", p.ID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	for _, want := range []string{"requester cli/tailkeeper", "credential write", `["tag:old"] -> ["tag:new"]`, "precondition projection sha256:00"} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("plan show lacks %q:\n%s", want, h.out)
		}
	}
}

// Sign shows the plan before it asks, and signs the file's own bytes: a signature
// over anything else would not verify against the plan a later apply loads.
func TestPlanSignShowsThePlanAndSignsTheStoredBytes(t *testing.T) {
	h, st, p := planHarness(t, false)
	key := plantest.NewKey(t)
	allowed := key.Allowed(t, "owner@example.com", signer.NamespacePlan)
	h.app.Loaded.Config.Gate.AllowedSigners = allowed
	h.app.Loaded.Config.Gate.SSHKeygen = key.Keygen
	shown := false
	h.r.Ask = func(string) (string, error) {
		shown = strings.Contains(h.out.String(), p.ID) && strings.Contains(h.out.String(), `["tag:old"] -> ["tag:new"]`)
		return p.ID, nil
	}
	if code := h.run("plan", "sign", p.ID, "--key", key.Path); code != 0 {
		t.Fatalf("sign exit %d: %s", code, h.err)
	}
	if !shown {
		t.Errorf("the plan was not rendered before the prompt:\n%s", h.out)
	}
	data, err := os.ReadFile(filepath.Join(st.Dir, p.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(st.SignedPath(p.ID))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := signer.Keygen{Path: key.Keygen}.Verify(context.Background(), allowed, "owner@example.com", data, sig)
	if err != nil {
		t.Fatalf("the signature does not verify over the stored plan bytes: %v", err)
	}
	if verified.Assurance != "session" {
		t.Errorf("assurance = %q, want session", verified.Assurance)
	}
}

// A signature file that does not verify stops apply before any write.
func TestApplyRefusesASignatureThatDoesNotVerify(t *testing.T) {
	h, st, p := planHarness(t, false)
	h.app.Loaded.Config.Gate.AllowedSigners = filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(h.app.Loaded.Config.Gate.AllowedSigners, []byte("owner@example.com namespaces=\"tailkeeper-plan\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, []byte("this is not a signature\n")); err != nil {
		t.Fatal(err)
	}
	if code := h.run("plan", "apply", p.ID); code == 0 {
		t.Fatalf("apply exit 0 with an invalid signature")
	}
	if !strings.Contains(h.err.String(), "signature") {
		t.Errorf("stderr = %q, want a signature refusal", h.err)
	}
}

// plan status reads the persisted result, not the plan file: a run that failed or
// whose outcome is unknown says so.
func TestPlanStatusReadsThePersistedResult(t *testing.T) {
	h, st, p := planHarness(t, false)
	for _, status := range []string{"applied", "failed", "outcome_unknown"} {
		if err := st.SaveResult(p.ID, []plan.Result{{Step: 0, Status: status, HTTPStatus: 200}}); err != nil {
			t.Fatal(err)
		}
		h.out.Reset()
		if code := h.run("plan", "status", "--json", p.ID); code != 0 {
			t.Fatalf("%s: exit %d: %s", status, code, h.err)
		}
		var got struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(h.out.Bytes(), &got); err != nil || got.Status != status {
			t.Errorf("%s: output %s (%v)", status, h.out, err)
		}
	}
}

// A confirmation that is not the plan ID signs nothing: the prompt is a check that
// the person read the plan, not only a place to type.
func TestPlanSignWithAWrongConfirmationSignsNothing(t *testing.T) {
	h, st, p := planHarness(t, false)
	key := plantest.NewKey(t)
	h.app.Loaded.Config.Gate.AllowedSigners = key.Allowed(t, "owner@example.com", signer.NamespacePlan)
	h.app.Loaded.Config.Gate.SSHKeygen = key.Keygen
	h.r.Ask = func(string) (string, error) { return "not the plan id", nil }
	if code := h.run("plan", "sign", p.ID, "--key", key.Path); code != 3 {
		t.Fatalf("exit %d, want 3: %s", code, h.err)
	}
	if files, _ := filepath.Glob(filepath.Join(st.Dir, "*.sig")); len(files) != 0 {
		t.Errorf("signature files = %v, want none after a wrong confirmation", files)
	}
}

// Signing reads the confirmation from the controlling terminal only. With no
// terminal, it refuses even when standard input is a pipe carrying the right plan
// ID: an agent that pipes the answer must not sign for the owner.
func TestPlanSignRefusesWithoutATTYEvenWhenStdinCarriesThePlanID(t *testing.T) {
	h, st, p := planHarness(t, false)
	key := plantest.NewKey(t)
	h.app.Loaded.Config.Gate.AllowedSigners = key.Allowed(t, "owner@example.com", signer.NamespacePlan)
	h.app.Loaded.Config.Gate.SSHKeygen = key.Keygen
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	if _, err := w.WriteString(p.ID + "\n"); err != nil {
		t.Fatal(err)
	}
	h.r.Stdin = r
	opened := false
	h.r.OpenTerminal = func() (*os.File, error) {
		opened = true
		return nil, errors.New("no controlling terminal")
	}
	if code := h.run("plan", "sign", p.ID, "--key", key.Path); code != 3 {
		t.Fatalf("exit %d, want 3: %s", code, h.err)
	}
	if !opened {
		t.Error("plan sign did not try to open the controlling terminal")
	}
	if !strings.Contains(h.err.String(), "terminal") {
		t.Errorf("stderr = %q, want a refusal naming the terminal", h.err)
	}
	if files, _ := filepath.Glob(filepath.Join(st.Dir, "*.sig")); len(files) != 0 {
		t.Errorf("signature files = %v, want none", files)
	}
}

// __exec-plan refuses a direct call with a terminal on standard input, whatever
// TAILKEEPER_REEXEC says: a person's terminal is not the executor's pipe.
func TestExecPlanRefusesATerminalStdin(t *testing.T) {
	h, _, p := planHarness(t, false)
	h.r.Getenv = func(string) string { return "1" }
	h.r.Stdin = strings.NewReader("")
	h.r.IsTTY = func(io.Reader) bool { return true }
	if code := h.run("__exec-plan", p.ID); code != 2 {
		t.Fatalf("exit %d, want 2: %s", code, h.err)
	}
	if !strings.Contains(h.err.String(), "internal") {
		t.Errorf("stderr = %q, want a refusal saying the command is internal", h.err)
	}
}

// signedPlanHarness is planHarness with the plan signed against an allowed_signers
// file the harness's gate configuration names, so apply reaches the spawner.
func signedPlanHarness(t *testing.T) (*harness, plan.Store, plan.Plan) {
	t.Helper()
	h, st, p := planHarness(t, false)
	key := plantest.NewKey(t)
	h.app.Loaded.Config.Gate.AllowedSigners = key.Allowed(t, "owner@example.com", signer.NamespacePlan)
	h.app.Loaded.Config.Gate.SSHKeygen = key.Keygen
	sealed, err := plantest.Sealed(t, p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Keygen{Path: key.Keygen}.Sign(context.Background(), key.Path, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, sig); err != nil {
		t.Fatal(err)
	}
	return h, st, p
}

// A failed result keeps the code its detail names: a precondition that moved exits
// 4, and the detail is printed after the result line, so the person sees both.
func TestPlanApplyMapsTheResultToItsCode(t *testing.T) {
	h, _, p := signedPlanHarness(t)
	h.r.Spawn = func(context.Context, []string, string, []string) ([]byte, []byte, error) {
		return []byte(`{"step":0,"status":"failed","http_status":412,"detail":"precondition_failed"}` + "\n"), nil, nil
	}
	if code := h.run("plan", "apply", p.ID); code != 4 {
		t.Fatalf("exit %d, want 4: %s", code, h.err)
	}
	for _, want := range []string{"plan " + p.ID + ": failed", "precondition_failed"} {
		if !strings.Contains(h.err.String(), want) {
			t.Errorf("stderr = %q, want %q", h.err, want)
		}
	}
}

// An unknown outcome exits 11 and says so; it is the only status that does.
func TestPlanApplyReportsAnUnknownOutcomeAsExit11(t *testing.T) {
	h, _, p := signedPlanHarness(t)
	h.r.Spawn = func(context.Context, []string, string, []string) ([]byte, []byte, error) {
		return []byte(`{"step":0,"status":"outcome_unknown","detail":"outcome_unknown: the change landed (upstream_unavailable)"}` + "\n"), nil, nil
	}
	if code := h.run("plan", "apply", p.ID); code != 11 {
		t.Fatalf("exit %d, want 11: %s", code, h.err)
	}
	if !strings.Contains(h.err.String(), "outcome_unknown") || !strings.Contains(h.err.String(), "landed") {
		t.Errorf("stderr = %q, want the unknown outcome and its detail", h.err)
	}
}

// An applied plan prints one result line and exits 0.
func TestPlanApplyPrintsTheAppliedResult(t *testing.T) {
	h, _, p := signedPlanHarness(t)
	h.r.Spawn = func(context.Context, []string, string, []string) ([]byte, []byte, error) {
		return []byte(`{"step":0,"status":"applied","http_status":200}` + "\n"), nil, nil
	}
	if code := h.run("plan", "apply", p.ID); code != 0 {
		t.Fatalf("exit %d, want 0: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), "plan "+p.ID+": applied") {
		t.Errorf("stdout = %q, want the applied result line", h.out)
	}
}

// A child that did not start still leaves a result line: the plan is used, and the
// person must see what the failure was.
func TestPlanApplyPrintsAResultLineForAChildThatDidNotStart(t *testing.T) {
	h, _, p := signedPlanHarness(t)
	h.r.Spawn = func(context.Context, []string, string, []string) ([]byte, []byte, error) {
		return nil, nil, errors.New("no such file or directory")
	}
	if code := h.run("plan", "apply", p.ID); code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, h.err)
	}
	for _, want := range []string{"plan " + p.ID + ": failed", "upstream_unavailable"} {
		if !strings.Contains(h.err.String(), want) {
			t.Errorf("stderr = %q, want %q", h.err, want)
		}
	}
}

// plan show says only what it knows: a signature file it did not verify is present,
// not valid.
func TestPlanShowSaysTheSignatureIsPresentButNotVerified(t *testing.T) {
	h, st, p := planHarness(t, false)
	if code := h.run("plan", "show", p.ID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), "signature no signature file") {
		t.Errorf("plan show = %q, want it to say there is no signature file", h.out)
	}
	if err := st.SaveSignature(p.ID, []byte("not a signature\n")); err != nil {
		t.Fatal(err)
	}
	h.out.Reset()
	if code := h.run("plan", "show", p.ID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), "signature file present (not verified)") {
		t.Errorf("plan show = %q, want the unverified signature", h.out)
	}
	if strings.Contains(h.out.String(), "signature verified") {
		t.Errorf("plan show verified a signature it never checked: %q", h.out)
	}
}

// An MCP client's name is its own claim, so the requester line says so.
func TestPlanShowMarksAnMCPRequesterUnverified(t *testing.T) {
	h, st, p := planHarness(t, false)
	p.ID = "0123456789ac"
	p.Requester = plan.Requester{Kind: "mcp", Client: "claude-code"}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	if code := h.run("plan", "show", p.ID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), "requester mcp/claude-code (unverified)") {
		t.Errorf("plan show = %q, want the unverified requester", h.out)
	}
	h.out.Reset()
	if code := h.run("plan", "show", "--json", p.ID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), `"requester": "mcp/claude-code (unverified)"`) {
		t.Errorf("plan show --json = %q, want the unverified requester", h.out)
	}
}

// plan --help works and names every command, and tailkeeper help lists them too.
func TestPlanHelpNamesEveryCommand(t *testing.T) {
	h := newHarness(t, nil)
	if code := h.run("plan", "--help"); code != 0 {
		t.Fatalf("plan --help exit %d: %s", code, h.err)
	}
	for _, want := range []string{"show", "sign", "verify", "apply", "status", "prune"} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("plan --help lacks %q:\n%s", want, h.out)
		}
	}
	h.out.Reset()
	if code := h.run("help"); code != 0 {
		t.Fatalf("help exit %d: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), "plan show | sign | verify | apply | status | prune") {
		t.Errorf("tailkeeper help does not list the plan commands:\n%s", h.out)
	}
}

// plan prune removes the plans that expired before its window, with their
// sidecars, and says how many.
func TestPlanPruneRemovesPlansExpiredBeforeTheWindow(t *testing.T) {
	h, st, _ := planHarness(t, false)
	now := time.Now().UTC()
	for _, c := range []struct {
		id      string
		expires time.Time
	}{
		{"0123456789ad", now.Add(-48 * time.Hour)},
		{"0123456789ae", now.Add(-time.Hour)},
	} {
		p := plan.Plan{
			Version: plan.Version, ID: c.id, Context: "test", TailnetID: apitest.Tailnet,
			Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
			Created:   c.expires.Add(-time.Hour), Expires: c.expires, EffectiveTier: "escalation", Flags: []string{},
			Steps: []plan.Step{{
				Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
				Scopes:       []string{"devices:core"},
				Args:         json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:new"]}`),
				Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
				PreImage:     json.RawMessage(`["tag:old"]`), Undo: "restore_pre_image", Summary: "Set tags",
				Operations: []string{"POST /api/v2/device/nAAAA11CNTRL/tags"},
			}},
		}
		if err := plan.Seal(&p); err != nil {
			t.Fatal(err)
		}
		// Written as the store writes a plan file: Save sweeps expired plans, which
		// would remove the older one before the command under test runs.
		if err := os.MkdirAll(st.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		data, err := plan.Canonical(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := safefile.WritePrivate(filepath.Join(st.Dir, p.ID+".json"), data, nil); err != nil {
			t.Fatal(err)
		}
	}
	if code := h.run("plan", "prune", "--older-than", "24h", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), `"removed": 1`) {
		t.Errorf("plan prune = %q, want one plan removed", h.out)
	}
	if st.Exists("0123456789ad") {
		t.Error("the plan expired 48 hours ago was kept")
	}
	if !st.Exists("0123456789ae") {
		t.Error("the plan expired an hour ago was pruned")
	}
}

// An unknown plan command has no way to reach a write, and prune is not an MCP
// tool: an agent may make and apply plans, but clearing them is the owner's.
func TestPlanPruneIsACLICommandOnly(t *testing.T) {
	if _, ok := newRegistry().Get("plan_prune"); ok {
		t.Fatal("plan_prune is registered as a tool")
	}
	for _, t2 := range newRegistry().All() {
		if strings.HasPrefix(t2.Meta.Name, "plan_") && t2.Meta.Name != "plan_status" && t2.Meta.Name != "plan_apply" {
			t.Errorf("unexpected plan tool %s", t2.Meta.Name)
		}
	}
}

// plan sign renders the plan on the same terminal it prompts on, so what the person
// answers to is in front of them.
func TestPlanSignRendersWhereItPrompts(t *testing.T) {
	h, _, p := planHarness(t, false)
	tty, err := os.CreateTemp(t.TempDir(), "tty")
	if err != nil {
		t.Fatal(err)
	}
	name := tty.Name()
	h.r.Stdin = strings.NewReader("")
	h.r.OpenTerminal = func() (*os.File, error) { return tty, nil }
	h.r.Ask = nil
	if code := h.run("plan", "sign", p.ID, "--key", filepath.Join(t.TempDir(), "unused")); code != 3 {
		t.Fatalf("exit %d, want 3 for a wrong answer: %s", code, h.err)
	}
	// The answer is the file's end: a read returns EOF, which is a refusal.
	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{p.ID, "tags", "type the plan id to sign: "} {
		if !strings.Contains(string(content), want) {
			t.Errorf("the terminal received %q, want %q", content, want)
		}
	}
	if h.out.Len() != 0 {
		t.Errorf("the plan was written to standard output instead of the terminal: %q", h.out)
	}
}

// __exec-plan proceeds when standard input is a pipe: the executor gives the child
// one, and only a real terminal is refused. The type check asks the kernel, so a
// pipe cannot pass for a person's terminal.
func TestExecPlanAcceptsAPipeOnStandardInput(t *testing.T) {
	h, _, p := planHarness(t, false)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	h.r.Stdin = r
	h.r.Getenv = func(k string) string {
		if k == creds.EnvReexec {
			return "1"
		}
		return ""
	}
	if code := h.run("__exec-plan", p.ID); code != 0 {
		t.Fatalf("exit %d, want 0: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), string(tkerr.PlanInvalid)) {
		t.Errorf("stdout = %q, want the child's failed result", h.out)
	}
}

// A plan a person denied reads denied in plan status, whose help line names the state,
// and plan apply refuses it with approval_denied (exit 3) and runs nothing: the
// refusal holds on the SSH route too, and the person makes a new plan.
func TestPlanStatusAndApplyReportADeniedPlan(t *testing.T) {
	h, st, p := planHarness(t, false)
	if err := st.MarkDenied(p.ID); err != nil {
		t.Fatal(err)
	}
	if code := h.run("plan", "status", "--json", p.ID); code != 0 {
		t.Fatalf("plan status exit %d: %s", code, h.err)
	}
	var got struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(h.out.Bytes(), &got); err != nil || got.Status != "denied" {
		t.Errorf("plan status output %s (%v), want denied", h.out, err)
	}
	h.out.Reset()
	h.err.Reset()
	if code := h.run("plan", "apply", p.ID); code != 3 {
		t.Fatalf("plan apply exit %d, want 3: %s", code, h.err)
	}
	if !strings.Contains(h.err.String(), "approval_denied") || !strings.Contains(h.err.String(), "make a new plan") {
		t.Errorf("stderr = %q, want approval_denied and the way out", h.err)
	}
	h.out.Reset()
	if code := h.run("plan", "--help"); code != 0 {
		t.Fatalf("plan --help exit %d: %s", code, h.err)
	}
	if !strings.Contains(h.out.String(), "pending, applied, failed, outcome_unknown, denied, used or expired") {
		t.Errorf("plan --help does not name the denied state:\n%s", h.out)
	}
}
