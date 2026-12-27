package doctor

import (
	"context"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/config"
)

func TestMCPAreasCheck(t *testing.T) {
	t.Run("omitted adds no row", func(t *testing.T) {
		_, a := newApp(t, allReadScopes(t))
		rep := Run(context.Background(), Input{App: a, Now: now})
		if got := status(rep, "mcp areas"); len(got) != 0 {
			t.Errorf("unexpected mcp areas rows: %v", got)
		}
	})
	t.Run("valid configured areas pass", func(t *testing.T) {
		_, a := newApp(t, allReadScopes(t))
		a.Loaded.Config.MCP = config.MCP{Profile: "reads", Areas: []string{"acl", "devices"}}
		rep := Run(context.Background(), Input{App: a, Now: now})
		if got := status(rep, "mcp areas"); len(got) != 1 || got[0] != OK {
			t.Fatalf("status = %v, want [ok] (%+v)", got, rep.Checks)
		}
		for _, c := range rep.Checks {
			if c.Name == "mcp areas" && (!strings.Contains(c.Detail, "9 tool(s)") || !strings.Contains(c.Detail, "acl, devices")) {
				t.Errorf("detail = %q", c.Detail)
			}
		}
	})
	t.Run("unknown area fails", func(t *testing.T) {
		_, a := newApp(t, allReadScopes(t))
		a.Loaded.Config.MCP = config.MCP{Profile: "reads", Areas: []string{"bogus"}}
		rep := Run(context.Background(), Input{App: a, Now: now})
		if got := status(rep, "mcp areas"); len(got) != 1 || got[0] != Fail {
			t.Fatalf("status = %v, want [fail]", got)
		}
		if rep.Err() == nil {
			t.Error("expected non-nil Err() for failing mcp areas check")
		}
	})
	t.Run("zero-tool intersection fails", func(t *testing.T) {
		_, a := newApp(t, allReadScopes(t))
		a.Loaded.Config.MCP = config.MCP{Profile: "reads", Areas: []string{"plan"}}
		rep := Run(context.Background(), Input{App: a, Now: now})
		if got := status(rep, "mcp areas"); len(got) != 1 || got[0] != Fail {
			t.Fatalf("status = %v, want [fail]", got)
		}
		if rep.Err() == nil {
			t.Error("expected non-nil Err() for zero-tool intersection")
		}
	})
}
