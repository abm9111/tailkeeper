//go:build !windows

package app

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/signer"
)

// An applied plan is logged with the approval the signer verified: the approver,
// the principal that signed and, for a software key, session assurance (design
// §8.2, §14). The plan file carries no approval of its own, so without the
// parameter the line would name no approver at all.
func TestAppliedPlanIsAuditedWithTheVerifiedApproval(t *testing.T) {
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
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
			Gate: config.Gate{PlansDir: plansDir, AllowedSigners: allowed, SSHKeygen: keygen},
		},
		Dirs: config.Dirs{State: state, Logs: state},
	}
	path := filepath.Join(state, audit.FileName)
	log, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{Context: "p", Tailnet: apitest.Tailnet, Loaded: loaded, Audit: log, AuditPath: path, AuditReads: "metadata"}

	st := plan.Store{Dir: plansDir}
	now := time.Now().UTC()
	args, err := json.Marshal(map[string]any{"device": "nAAAA11CNTRL", "tags": []string{"tag:b"}})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := plan.Canonical([]string{"tag:a"})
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
			Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
			PreImage:     pre, Undo: "restore_pre_image", Summary: "Set tags",
			Operations: []string{"POST /api/v2/device/nAAAA11CNTRL/tags"},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	body, err := executor.SealedBytes(p)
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
	spawn := func(context.Context, []string, string, []string) ([]byte, []byte, error) {
		return []byte(`{"step":0,"status":"applied","http_status":200}` + "\n"), nil, nil
	}
	applied, err := executor.ApplyWith(context.Background(), a, st, p.ID, spawn)
	if err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if len(applied.Results) != 1 || applied.Results[0].Status != "applied" {
		t.Fatalf("results = %+v, want one applied result", applied.Results)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if !strings.Contains(l, `"write_intent"`) {
			continue
		}
		seen = true
		for _, want := range []string{`"approver":"signature"`, `"assurance":"session"`, `"principal":"owner@example.com"`, p.ID, p.Digest} {
			if !strings.Contains(l, want) {
				t.Errorf("intent line %q lacks %q", l, want)
			}
		}
	}
	if !seen {
		t.Fatalf("the log holds no write_intent line: %s", data)
	}
}
