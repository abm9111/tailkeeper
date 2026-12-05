//go:build !windows

package tools_test

import (
	"encoding/json"
	"strings"
	"testing"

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
