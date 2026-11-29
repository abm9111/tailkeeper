package mcpserver

import (
	"context"
	"testing"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/registry"
)

type writeProbeIn struct {
	Device string   `json:"device" jsonschema:"the device ID"`
	Tags   []string `json:"tags,omitempty" jsonschema:"the tags to set"`
}

type writeProbeOut struct {
	Status string `json:"status"`
	PlanID string `json:"plan_id"`
}

func writeProbeToolFor(name string, tier registry.Tier, area, verb string) registry.Tool {
	return registry.Define(registry.Meta{
		Name: name, Area: area, Verb: verb, Summary: "Change a device through a plan.",
		Tier: tier, Stage: registry.StageGA, Credential: registry.CredWrite,
		Plans: true, Scopes: []string{"devices:core"}, Operations: []string{"POST /device/{id}/tags"},
		Title: "Change a device",
	}, func(context.Context, *registry.Env, writeProbeIn) (writeProbeOut, error) {
		return writeProbeOut{Status: "approval_required", PlanID: "0123456789ab"}, nil
	})
}

func writeProbeTool() registry.Tool {
	return writeProbeToolFor("zz_write_probe", registry.TierEscalation, "zz", "write-probe")
}

func addWriteProbe(t *testing.T, a *app.App) {
	t.Helper()
	if err := a.Registry.Add(writeProbeTool()); err != nil {
		t.Fatal(err)
	}
}

// writeEnabledApp is an App whose selected context has a write credential.
func writeEnabledApp(t *testing.T) *app.App {
	t.Helper()
	a := newApp(t, nil)
	a.Context = "test"
	a.Loaded = &config.Loaded{Config: config.Config{Contexts: map[string]config.Context{
		"test": {TailnetID: apitest.Tailnet, Credentials: config.Credentials{
			Write: &config.Provider{Provider: "exec", Command: []string{"/bin/true"}},
		}},
	}}}
	return a
}
