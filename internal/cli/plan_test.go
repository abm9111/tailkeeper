package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/signer"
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
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	h, st, p := planHarness(t, false)
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed_signers")
	line := `owner@example.com namespaces="tailkeeper-plan" ` + strings.TrimSpace(string(pub)) + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	h.app.Loaded.Config.Gate.AllowedSigners = allowed
	h.app.Loaded.Config.Gate.SSHKeygen = keygen
	shown := false
	h.r.Ask = func(string) (string, error) {
		shown = strings.Contains(h.out.String(), p.ID) && strings.Contains(h.out.String(), `["tag:old"] -> ["tag:new"]`)
		return p.ID, nil
	}
	if code := h.run("plan", "sign", p.ID, "--key", key); code != 0 {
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
	verified, err := signer.Keygen{Path: keygen}.Verify(context.Background(), allowed, "owner@example.com", data, sig)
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
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	h, st, p := planHarness(t, false)
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed_signers")
	line := `owner@example.com namespaces="tailkeeper-plan" ` + strings.TrimSpace(string(pub)) + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	h.app.Loaded.Config.Gate.AllowedSigners = allowed
	h.app.Loaded.Config.Gate.SSHKeygen = keygen
	h.r.Ask = func(string) (string, error) { return "not the plan id", nil }
	if code := h.run("plan", "sign", p.ID, "--key", key); code != 3 {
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
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	h, st, p := planHarness(t, false)
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed_signers")
	line := `owner@example.com namespaces="tailkeeper-plan" ` + strings.TrimSpace(string(pub)) + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	h.app.Loaded.Config.Gate.AllowedSigners = allowed
	h.app.Loaded.Config.Gate.SSHKeygen = keygen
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
	if code := h.run("plan", "sign", p.ID, "--key", key); code != 3 {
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
