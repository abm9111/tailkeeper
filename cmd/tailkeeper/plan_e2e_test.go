//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/cli"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/plantest"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/signer"
)

// planCeremonyEnv builds an App against the fake API. The write provider is exec
// with a harmless wrapper: the test replaces the spawner, so no process starts.
func planCeremonyEnv(t *testing.T) (*apitest.Fake, *app.App, *config.Loaded, plan.Store) {
	t.Helper()
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice("nAAAA11CNTRL", []string{"tag:old"})
	state := t.TempDir()
	plansDir := filepath.Join(state, "plans")
	loaded := &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"p": {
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
	log, err := audit.Open(filepath.Join(state, "audit.jsonl"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	env := &registry.Env{API: f.Client(t), Config: loaded, Context: "p", Tailnet: apitest.Tailnet, Now: time.Now}
	a := &app.App{Loaded: loaded, Context: "p", Tailnet: apitest.Tailnet, Env: env, Audit: log, AuditReads: "metadata"}
	env.ApplyPlan = a.ApplyPlan
	return f, a, loaded, plan.Store{Dir: plansDir}
}

func ceremonyRunner(a *app.App) (*cli.Runner, *bytes.Buffer, *bytes.Buffer) {
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	return &cli.Runner{
		Stdout: out, Stderr: errOut, Stdin: strings.NewReader(""),
		Getenv:            func(string) string { return "" },
		Build:             func(context.Context, string) (*app.App, error) { return a, nil },
		BuildNoCredential: func(context.Context, string) (*app.App, error) { return a, nil },
	}, out, errOut
}

func writeCfg(name string) string {
	if name == creds.EnvWriteClientID {
		return apitest.ClientID
	}
	if name == creds.EnvWriteClientSecret {
		return apitest.ClientSecret
	}
	return ""
}

// The whole ceremony end to end: the tool builds a plan, ssh-keygen signs it, the
// owner's terminal answer is injected, apply records the approval and the child
// sends exactly one tag write.
func TestTheWholeCeremonyAgainstTheFake(t *testing.T) {
	key := plantest.NewKey(t)
	f, a, loaded, st := planCeremonyEnv(t)
	r, out, errOut := ceremonyRunner(a)

	if code := r.Run(context.Background(), []string{"--json", "devices", "set-tags", "nAAAA11CNTRL", "--tags", "tag:new,tag:prod"}); code != 0 {
		t.Fatalf("set-tags exit %d: %s", code, errOut)
	}
	var receipt struct {
		PlanID string `json:"planId"`
	}
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil || receipt.PlanID == "" {
		t.Fatalf("receipt %s: %v", out, err)
	}
	planID := receipt.PlanID

	allowed := key.Allowed(t, "owner@example.com", signer.NamespacePlan)
	loaded.Config.Gate.AllowedSigners = allowed
	loaded.Config.Gate.SSHKeygen = key.Keygen

	r.Ask = func(string) (string, error) { return planID, nil }
	out.Reset()
	errOut.Reset()
	if code := r.Run(context.Background(), []string{"--json", "plan", "sign", planID, "--key", key.Path}); code != 0 {
		t.Fatalf("sign exit %d: %s", code, errOut)
	}

	out.Reset()
	errOut.Reset()
	r.Spawn = func(ctx context.Context, _ []string, _ string, args []string) ([]byte, []byte, error) {
		id := args[len(args)-1]
		res := executor.RunChildWith(ctx, loaded, st, id, writeCfg,
			api.Options{BaseURL: f.URL(), Sleep: func(context.Context, time.Duration) error { return nil }})
		b, err := json.Marshal(res)
		return append(b, '\n'), nil, err
	}
	if code := r.Run(context.Background(), []string{"--json", "plan", "apply", planID}); code != 0 {
		t.Fatalf("apply exit %d: %s", code, errOut)
	}
	var applied struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(out.Bytes(), &applied); err != nil || applied.Status != "applied" {
		t.Fatalf("apply output %s: %v", out, err)
	}
	writes := f.Writes()
	if len(writes) != 1 {
		t.Fatalf("%d tag writes, want exactly 1", len(writes))
	}
	if got, want := strings.Join(writes[0].Tags, ","), "tag:new,tag:prod"; got != want {
		t.Errorf("written tags = %q, want %q", got, want)
	}
	if got := f.TokenForm().Get("scope"); got != "devices:core" {
		t.Errorf("token scope = %q, want devices:core", got)
	}

	out.Reset()
	errOut.Reset()
	if code := r.Run(context.Background(), []string{"--json", "plan", "verify", planID}); code != 0 {
		t.Fatalf("verify exit %d: %s", code, errOut)
	}
	var verified struct {
		Valid     bool   `json:"valid"`
		Assurance string `json:"assurance"`
	}
	if err := json.Unmarshal(out.Bytes(), &verified); err != nil || !verified.Valid || verified.Assurance != "session" {
		t.Errorf("verify output %s: %v", out, err)
	}
}
