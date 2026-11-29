package registry

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/platform"
)

// writeMeta is a complete write tool: the write credential, a plan receipt and
// the one operation it may send. A write tier that lacks one of the three is
// refused (design §5.3, §7.1, §9).
func writeMeta(name string) Meta {
	return Meta{
		Name: name, Area: "device", Verb: "set-tags", Summary: "set a device's tags",
		Tier: TierReversible, Stage: StageGA, Credential: CredWrite, Plans: true,
		Scopes: []string{"devices:core"}, Operations: []string{"POST /device/{id}/tags"},
	}
}

func TestWriteTierNeedsPlansAndWriteCredential(t *testing.T) {
	base := writeMeta("device_set_tags")
	if err := New().Add(echoTool(base)); err != nil {
		t.Fatalf("a complete write tool was refused: %v", err)
	}
	for name, change := range map[string]func(*Meta){
		"no plans":        func(m *Meta) { m.Plans = false },
		"read credential": func(m *Meta) { m.Credential = CredRead },
		"no operations":   func(m *Meta) { m.Operations = nil },
	} {
		m := base
		change(&m)
		if err := New().Add(echoTool(m)); err == nil || !strings.Contains(err.Error(), "write credential, plans") {
			t.Errorf("%s: err = %v, want it to name the write credential, plans and operations", name, err)
		}
	}
	// The asynchronous approval returns this receipt; its JSON names are the
	// contract every surface reads (design §8.5).
	b, err := json.Marshal(PlanReceipt{
		Status: "approval_required", PlanID: "0123456789ab", Digest: "sha256:x",
		EffectiveTier: "escalation", Summary: "tag the device",
		ApproveVia: []string{"tailkeeper plan sign 0123456789ab"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"status":"approval_required"`, `"planId":"0123456789ab"`,
		`"digest":"sha256:x"`, `"expires"`, `"effective_tier":"escalation"`, `"summary":"tag the device"`,
		`"approve_via":["tailkeeper plan sign 0123456789ab"]`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("PlanReceipt JSON %s lacks %s", b, key)
		}
	}
}

func TestReadsProfileListsNoWriteTool(t *testing.T) {
	r := New()
	if err := r.Add(echoTool(readMeta("echo_get", "echo", "get"))); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(echoTool(writeMeta("device_set_tags"))); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		profile string
		want    bool
	}{{"reads", false}, {"core", platform.Plans}, {"full", platform.Plans}} {
		list, err := r.Profile(c.profile, false)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tool := range list {
			if tool.Meta.Name == "device_set_tags" {
				found = true
			}
		}
		if found != c.want {
			t.Errorf("profile %s lists the write tool: %v, want %v", c.profile, found, c.want)
		}
	}
}

// Without a write credential the MCP server hides write tools; the CLI keeps
// them and answers credential_class_disabled when one runs (design §7.1).
func TestProfileWithHidesWriteWithoutCredential(t *testing.T) {
	r := New()
	if err := r.Add(echoTool(writeMeta("device_set_tags"))); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		list, err := r.ProfileWith("full", false, enabled)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tool := range list {
			if tool.Meta.Name == "device_set_tags" {
				found = true
			}
		}
		if want := enabled && platform.Plans; found != want {
			t.Errorf("ProfileWith(full, writeEnabled=%v) lists the write tool: %v, want %v", enabled, found, want)
		}
	}
}

// Plan control belongs to core and full, not reads: it is not a read a host pays
// for on every turn. CoreOnly keeps a local-tier tool out of the reads profile.
func TestCoreOnlyToolIsNotInTheReadsProfile(t *testing.T) {
	r := New()
	tool := Define(Meta{
		Name: "plan_status", Area: "plan", Verb: "status", Summary: "show a plan",
		Tier: TierLocal, Stage: StageGA, Credential: CredNone, CoreOnly: true,
	}, func(context.Context, *Env, struct{}) (struct{}, error) { return struct{}{}, nil })
	if err := r.Add(tool); err != nil {
		t.Fatal(err)
	}
	reads, err := r.Profile("reads", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range reads {
		if tool.Meta.Name == "plan_status" {
			t.Fatal("a CoreOnly tool is in the reads profile")
		}
	}
	core, err := r.Profile("core", false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range core {
		found = found || tool.Meta.Name == "plan_status"
	}
	if found != platform.Plans {
		t.Fatalf("a CoreOnly tool in the core profile: %v, want %v (plans run on this platform: %v)", found, platform.Plans, platform.Plans)
	}
}
