package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/platform"
)

func serveAndCountTools(t *testing.T, h *harness, args ...string) (int, int) {
	t.Helper()
	listed := -1
	h.r.ServeMCP = func(ctx context.Context, srv *mcp.Server) error {
		st, ct := mcp.NewInMemoryTransports()
		ss, err := srv.Connect(ctx, st, nil)
		if err != nil {
			return err
		}
		defer func() { _ = ss.Close() }()
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, ct, nil)
		if err != nil {
			return err
		}
		defer func() { _ = cs.Close() }()
		res, err := cs.ListTools(ctx, nil)
		if err != nil {
			return err
		}
		listed = len(res.Tools)
		return nil
	}
	return h.run(args...), listed
}

func TestMCPAreasFlagAndConfigOverride(t *testing.T) {
	t.Run("comma separated", func(t *testing.T) {
		h := newHarness(t, nil)
		code, n := serveAndCountTools(t, h, "mcp", "--areas", "acl,devices")
		if code != 0 || n != 9 || h.out.Len() != 0 {
			t.Fatalf("exit=%d listed=%d stdout=%q stderr=%q", code, n, h.out, h.err)
		}
	})
	t.Run("repeatable", func(t *testing.T) {
		h := newHarness(t, nil)
		code, n := serveAndCountTools(t, h, "mcp", "--areas", "acl", "--areas", "devices")
		if code != 0 || n != 9 || h.out.Len() != 0 {
			t.Fatalf("exit=%d listed=%d stdout=%q stderr=%q", code, n, h.out, h.err)
		}
	})
	t.Run("config areas used when flag omitted", func(t *testing.T) {
		h := newHarness(t, nil)
		h.app.Loaded = &config.Loaded{Config: config.Config{MCP: config.MCP{Profile: "reads", Areas: []string{"acl"}}}}
		code, n := serveAndCountTools(t, h, "mcp")
		if code != 0 || n != 5 || h.out.Len() != 0 {
			t.Fatalf("exit=%d listed=%d stdout=%q stderr=%q", code, n, h.out, h.err)
		}
	})
	t.Run("cli flag overrides config areas", func(t *testing.T) {
		h := newHarness(t, nil)
		h.app.Loaded = &config.Loaded{Config: config.Config{MCP: config.MCP{Profile: "reads", Areas: []string{"acl"}}}}
		code, n := serveAndCountTools(t, h, "mcp", "--areas", "dns")
		if code != 0 || n != 1 || h.out.Len() != 0 {
			t.Fatalf("exit=%d listed=%d stdout=%q stderr=%q", code, n, h.out, h.err)
		}
	})
	t.Run("all clears configured areas", func(t *testing.T) {
		h := newHarness(t, nil)
		h.app.Loaded = &config.Loaded{Config: config.Config{MCP: config.MCP{Profile: "reads", Areas: []string{"acl"}}}}
		code, n := serveAndCountTools(t, h, "mcp", "--areas", "all")
		if code != 0 || n != 46 || h.out.Len() != 0 {
			t.Fatalf("exit=%d listed=%d stdout=%q stderr=%q", code, n, h.out, h.err)
		}
	})
}

func TestMCPAreasRejectsBadFlagsBeforeBuild(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"empty":          {[]string{"mcp", "--areas", ""}, "empty entry"},
		"trailing comma": {[]string{"mcp", "--areas", "acl,"}, "empty entry"},
		"whitespace":     {[]string{"mcp", "--areas", " acl"}, "surrounding whitespace"},
		"all combined":   {[]string{"mcp", "--areas", "all,acl"}, "cannot be combined"},
		"all repeated":   {[]string{"mcp", "--areas", "all", "--areas", "acl"}, "cannot be combined"},
		"duplicate":      {[]string{"mcp", "--areas", "acl,acl"}, "more than once"},
		"uppercase":      {[]string{"mcp", "--areas", "ACL"}, "lowercase letters, digits or hyphens"},
		"unknown typo":   {[]string{"mcp", "--areas", "devcies"}, `unknown area "devcies"`},
		"oversized":      {[]string{"mcp", "--areas", strings.Repeat("a", maxFlagText+1)}, "--areas"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			built := false
			h.r.Build = func(context.Context, string) (*app.App, error) {
				built = true
				return h.app, nil
			}
			if code := h.run(tc.args...); code != 2 || built || h.out.Len() != 0 || !strings.Contains(h.err.String(), tc.want) {
				t.Errorf("args=%v: exit=%d built=%v stdout=%q stderr=%q want %q", tc.args, code, built, h.out, h.err, tc.want)
			}
		})
	}
}

func TestMCPAreasUnknownAndEmptyIntersectionExitTwo(t *testing.T) {
	wantPlan := "set mcp.profile to core or full"
	if !platform.Plans {
		wantPlan = platform.PlansReason
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"unknown": {[]string{"mcp", "--areas", "bogus"}, `unknown area "bogus"`},
		"empty":   {[]string{"mcp", "--profile", "reads", "--areas", "plan"}, wantPlan},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			code, _ := serveAndCountTools(t, h, tc.args...)
			if code != 2 || h.out.Len() != 0 || !strings.Contains(h.err.String(), tc.want) {
				t.Errorf("exit=%d stdout=%q stderr=%q want %q", code, h.out, h.err, tc.want)
			}
		})
	}
}
