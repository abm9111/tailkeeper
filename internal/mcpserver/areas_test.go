package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/platform"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

func TestAreaFilterAdvertisesOnlyMatchingToolsAndResources(t *testing.T) {
	f := apitest.New(t)
	a := newApp(t, f)
	cs := connect(t, a, Options{Profile: "reads", Areas: []string{"acl", "devices"}})

	toolsRes, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	totalBytes := 0
	for _, tl := range toolsRes.Tools {
		names = append(names, tl.Name)
		b, err := json.Marshal(tl)
		if err != nil {
			t.Fatal(err)
		}
		totalBytes += len(b)
	}
	if len(names) != 9 {
		t.Fatalf("listed %d tools (%v), want 9 strictly in acl and devices (no tailkeeper_info)", len(names), names)
	}
	if slices.Contains(names, "tailkeeper_info") || slices.Contains(names, "dns_get") {
		t.Fatalf("unexpected tools advertised: %v", names)
	}
	if totalBytes >= toolListBudget/2 {
		t.Errorf("filtered tool bytes = %d, expected well below half of %d", totalBytes, toolListBudget)
	}

	resList, err := cs.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var uris []string
	for _, r := range resList.Resources {
		uris = append(uris, r.URI)
	}
	slices.Sort(uris)
	if want := []string{"tailnet://acl", "tailnet://devices"}; !slices.Equal(uris, want) {
		t.Errorf("resources = %v, want %v", uris, want)
	}

	if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "tailnet://dns"}); err == nil {
		t.Error("expected ReadResource(tailnet://dns) to fail when dns area is excluded")
	}

	instr := cs.InitializeResult().Instructions
	if !strings.Contains(instr, "tools in other areas") || !strings.Contains(instr, "--areas / mcp.areas") {
		t.Errorf("instructions must summarize area-hidden tools compactly: %q", instr)
	}
	if strings.Contains(instr, "dns_get") {
		t.Errorf("instructions must not list every area-excluded tool name: %q", instr)
	}

	call := callTool(t, cs, "dns_get", map[string]any{})
	if !call.IsError {
		t.Fatal("area-excluded tool ran")
	}
	msg := text(call, 0)
	if !strings.HasPrefix(msg, "tool_hidden: ") || !strings.Contains(msg, "--areas or mcp.areas") {
		t.Errorf("dns_get error = %q", msg)
	}
	if len(f.Requests()) != 0 || f.TokenRequests() != 0 {
		t.Errorf("hidden tool touched API: reqs=%d tokens=%d", len(f.Requests()), f.TokenRequests())
	}
	log, err := os.ReadFile(a.AuditPath)
	if err != nil || !strings.Contains(string(log), `"code":"tool_hidden"`) || !strings.Contains(string(log), `"tool":"dns_get"`) {
		t.Errorf("audit log missing tool_hidden for dns_get: %s (%v)", log, err)
	}
}

func TestHiddenReasonPrecedenceWithAreas(t *testing.T) {
	planMeta := registry.Meta{Name: "plan_status", Area: "plan", Tier: registry.TierLocal, CoreOnly: true}
	wantPlanReads := "set mcp.profile to core or full"
	wantPlanCore := "advertised areas (acl)"
	if !platform.Plans {
		wantPlanReads = platform.PlansReason
		wantPlanCore = platform.PlansReason
	}
	if got := hiddenReason(planMeta, Options{Profile: "reads", Areas: []string{"acl"}}, writeRoute{}); !strings.Contains(got, wantPlanReads) {
		t.Errorf("reads+area for plan_status = %q, want %q", got, wantPlanReads)
	}
	if got := hiddenReason(planMeta, Options{Profile: "core", Areas: []string{"acl"}}, writeRoute{}); !strings.Contains(got, wantPlanCore) {
		t.Errorf("core+area for plan_status = %q, want %q", got, wantPlanCore)
	}
	writeMeta := registry.Meta{Name: "device_set_tags", Area: "devices", Tier: registry.TierEscalation, Plans: true}
	wantWriteNoRoute := "no write route"
	wantWriteWithRoute := "advertised areas (acl)"
	if !platform.Plans {
		wantWriteNoRoute = platform.PlansReason
		wantWriteWithRoute = platform.PlansReason
	}
	if got := hiddenReason(writeMeta, Options{Profile: "core", Areas: []string{"acl"}}, writeRoute{}); !strings.Contains(got, wantWriteNoRoute) {
		t.Errorf("core+area without write route = %q, want %q", got, wantWriteNoRoute)
	}
	if got := hiddenReason(writeMeta, Options{Profile: "core", Areas: []string{"acl"}}, writeRoute{ok: true}); !strings.Contains(got, wantWriteWithRoute) {
		t.Errorf("core+area with write route = %q, want %q", got, wantWriteWithRoute)
	}
	alphaMeta := registry.Meta{Name: "oauth_apps_list", Area: "oauth-apps", Tier: registry.TierRead, Stage: registry.StageAlpha}
	if got := hiddenReason(alphaMeta, Options{Profile: "reads", EnableAlpha: false, Areas: []string{"acl"}}, writeRoute{}); !strings.Contains(got, "--enable-alpha") {
		t.Errorf("no-alpha+area for oauth_apps_list = %q, want alpha reason before area", got)
	}
	if got := hiddenReason(alphaMeta, Options{Profile: "reads", EnableAlpha: true, Areas: []string{"acl"}}, writeRoute{}); !strings.Contains(got, "advertised areas (acl)") {
		t.Errorf("alpha+area for oauth_apps_list = %q, want area reason", got)
	}
}

func TestZeroToolAreaIntersectionFailsFast(t *testing.T) {
	a := newApp(t, nil)
	wantPlan := "set mcp.profile to core or full"
	if !platform.Plans {
		wantPlan = platform.PlansReason
	}
	for name, tc := range map[string]struct {
		opts Options
		want string
	}{
		"plan in reads":      {Options{Profile: "reads", Areas: []string{"plan"}}, wantPlan},
		"alpha without flag": {Options{Profile: "reads", Areas: []string{"oauth-apps"}}, "--enable-alpha"},
		"unknown area":       {Options{Profile: "reads", Areas: []string{"nope"}}, `unknown area "nope"`},
	} {
		_, err := New(a, tc.opts)
		e, ok := tkerr.As(err)
		if !ok || e.Code != tkerr.Usage || !strings.Contains(e.Message, tc.want) {
			t.Errorf("%s: err = %v, want usage containing %q", name, err, tc.want)
		}
	}
	cs := connect(t, a, Options{Profile: "reads", EnableAlpha: true, Areas: []string{"oauth-apps"}})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 2 {
		t.Fatalf("oauth-apps with alpha advertised %d tools, want 2", len(res.Tools))
	}
}
