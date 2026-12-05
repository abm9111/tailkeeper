//go:build !windows

package tools_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// A context with no write route is told both ways to get one: a write provider, and, on a Mac,
// the Touch ID approver that setup_writes sets up. The refusal used to name only the provider.
func TestPlannerRefusalNamesTheTouchIDRouteToo(t *testing.T) {
	_, env, _ := planEnv(t, "owner@example.com", nil)
	cctx := env.Config.Config.Contexts["prod"]
	cctx.Credentials.Write = nil
	env.Config.Config.Contexts["prod"] = cctx
	in, err := json.Marshal(map[string]any{"device": planDevice, "tags": []string{"tag:prod"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = call(t, newRegistry(t), env, "device_set_tags", string(in))
	e := tkerr.From(err)
	if e.Code != tkerr.CredentialClassDisabled {
		t.Fatalf("err = %v, want credential_class_disabled", err)
	}
	if !strings.Contains(e.Message, "no Touch ID approver") || !strings.Contains(e.Hint, "exec or oidc") || !strings.Contains(e.Hint, "setup_writes") {
		t.Errorf("message %q, hint %q: want both write routes named", e.Message, e.Hint)
	}
}

// A gate that names the Touch ID approver is a write route only where the helper can run and
// setup has pinned it (R3-03). Otherwise the planner makes no plan and says what is missing,
// so that no plan is built that plan_apply would then refuse.
func TestPlannerRefusesAnApproverThatCannotRunHere(t *testing.T) {
	for _, c := range []struct {
		name  string
		block *config.Approver
		runs  bool
		gap   string
	}{
		{"not pinned", &config.Approver{Kind: config.KindTouchID}, true, "run setup_writes on a Mac first"},
		{"off macOS", &config.Approver{Kind: config.KindTouchID, TeamID: approverTeam, KeySetHash: approverHash}, false, "the Touch ID helper runs on macOS only"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, env, st := planEnv(t, "owner@example.com", nil)
			cctx := env.Config.Config.Contexts["prod"]
			cctx.Credentials.Write = nil
			env.Config.Config.Contexts["prod"] = cctx
			env.Config.Config.Gate.Approver = c.block
			env.TouchID = c.runs
			in, err := json.Marshal(map[string]any{"device": planDevice, "tags": []string{"tag:prod"}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = call(t, newRegistry(t), env, "device_set_tags", string(in))
			e := tkerr.From(err)
			if e.Code != tkerr.CredentialClassDisabled {
				t.Fatalf("err = %v, want credential_class_disabled", err)
			}
			if !strings.Contains(e.Message, "Touch ID approver") || !strings.Contains(e.Message, c.gap) {
				t.Errorf("message %q: want the approver named with its gap %q", e.Message, c.gap)
			}
			if entries, _ := os.ReadDir(st.Dir); len(entries) != 0 {
				t.Errorf("plans directory holds %d entries, want none", len(entries))
			}
		})
	}
}
