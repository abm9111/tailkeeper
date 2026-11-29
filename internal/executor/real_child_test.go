package executor

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/signer"
)

const realDevice = "nAAAA11CNTRL"

// realApp is the parent the real-child test runs with: the selected context's
// write provider is the wrapper that injects the test's write credential.
type realApp struct {
	cfg     *config.Loaded
	wrapper []string
	log     *audit.Log
}

func (a *realApp) RecordIntent(p plan.Plan, _ plan.Approval) (plan.IntentRecord, error) {
	seq, hash, err := a.log.AppendRecord("write_intent", map[string]any{"plan": p.ID, "digest": p.Digest})
	return plan.IntentRecord{Seq: seq, Hash: hash}, err
}
func (a *realApp) RecordResult(plan.Plan, plan.Approval, plan.Result) error { return nil }
func (a *realApp) GateConfig() (config.Gate, string)                        { return a.cfg.Config.Gate, a.cfg.Dirs.State }
func (a *realApp) ContextName() string                                      { return "p" }
func (a *realApp) WriteProvider() (config.Provider, bool) {
	return config.Provider{Provider: "exec", Command: a.wrapper}, true
}

// TestRealChildAppliesAPlan starts the actual tailkeeper binary under the real
// execSpawner. The child loads the configuration file, verifies the signature
// itself, re-checks the gate, takes its own run marker and sends the one tag
// write. Nothing in this test replaces a production seam but the spawner's self
// path, which names the freshly built binary.
func TestRealChildAppliesAPlan(t *testing.T) {
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not available to build the binary")
	}
	bin := filepath.Join(t.TempDir(), "tailkeeper")
	build := exec.Command("go", "build", "-tags", "testapi", "-o", bin, "./cmd/tailkeeper")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(realDevice, []string{"tag:a"})

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("TAILKEEPER_TEST_API_BASE_URL", f.URL())
	state := filepath.Join(home, ".local", "state", "tailkeeper")
	configDir := filepath.Join(home, "config", "tailkeeper")
	if runtime.GOOS == "darwin" {
		state = filepath.Join(home, "Library", "Application Support", "tailkeeper", "state")
		configDir = filepath.Join(home, "Library", "Application Support", "tailkeeper")
	}

	keyDir := t.TempDir()
	key := filepath.Join(keyDir, "k")
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(keyDir, "allowed_signers")
	line := `owner@example.com namespaces="tailkeeper-plan" ` + strings.TrimSpace(string(pub)) + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	wrapper := []string{"/usr/bin/env",
		"TAILKEEPER_WRITE_CLIENT_ID=" + apitest.ClientID,
		"TAILKEEPER_WRITE_CLIENT_SECRET=" + apitest.ClientSecret}
	plansDir := filepath.Join(state, "plans")
	auditFile := filepath.Join(home, "audit.jsonl")
	cfg := &config.Loaded{
		Config: config.Config{
			Audit: config.Audit{File: auditFile},
			Contexts: map[string]config.Context{"p": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: wrapper},
				},
			}},
			Gate: config.Gate{PlansDir: plansDir, AllowedSigners: allowed, SSHKeygen: keygen},
		},
		Dirs: config.Dirs{State: state, Logs: state},
	}
	data, err := json.Marshal(cfg.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, config.FileName), data, 0o600); err != nil {
		t.Fatal(err)
	}

	st := plan.Store{Dir: plansDir}
	now := time.Now().UTC()
	args, err := json.Marshal(map[string]any{"device": realDevice, "tags": []string{"tag:b"}})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := plan.Canonical([]string{"tag:a"})
	if err != nil {
		t.Fatal(err)
	}
	projection, err := projection([]string{"tag:a"})
	if err != nil {
		t.Fatal(err)
	}
	p := plan.Plan{
		Version: plan.Version, ID: "0123456789ab", Context: "p", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: args,
			Precondition: plan.Precondition{Kind: "projection", Value: projection},
			PreImage:     pre, Undo: "restore_pre_image", Summary: "Set tags",
			Operations: []string{"POST " + api.Path("device/%s/tags", realDevice)},
		}},
	}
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
	sig, err := signer.Keygen{Path: keygen}.Sign(context.Background(), key, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, sig); err != nil {
		t.Fatal(err)
	}

	log, err := audit.Open(auditFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &realApp{cfg: cfg, wrapper: wrapper, log: log}
	spawn := func(ctx context.Context, w []string, _ string, args []string) ([]byte, []byte, error) {
		return execSpawner(ctx, w, bin, args)
	}
	got, err := ApplyWith(context.Background(), a, st, p.ID, spawn)
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(got.Results) != 1 || got.Results[0].Status != "applied" {
		t.Fatalf("results = %+v, want one applied result", got.Results)
	}
	writes := f.Writes()
	if len(writes) != 1 || strings.Join(writes[0].Tags, ",") != "tag:b" {
		t.Fatalf("writes = %+v, want one write of tag:b", writes)
	}
}

// execSpawner gives the child TAILKEEPER_REEXEC=1, keeps the wrapper before the
// binary and passes the context flag through.
func TestExecSpawnerKeepsTheWrapperAndMarksTheChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture is a POSIX shell script")
	}
	dir := t.TempDir()
	self := filepath.Join(dir, "self.sh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$TAILKEEPER_REEXEC\" \"$WRAPPER\" \"$@\"\n"
	if err := os.WriteFile(self, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	out, _, err := execSpawner(context.Background(), []string{"/usr/bin/env", "WRAPPER=kept"}, self,
		[]string{"--context", "p", "__exec-plan", "0123456789ab"})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 || lines[0] != "1" || lines[1] != "kept" {
		t.Fatalf("child saw %q, want TAILKEEPER_REEXEC=1 and the wrapper", out)
	}
	rest := strings.Join(lines[2:], " ")
	if !strings.Contains(rest, "--context p __exec-plan 0123456789ab") {
		t.Errorf("argv = %q, want the context and plan ID", rest)
	}
}
