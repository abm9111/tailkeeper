package tools_test

import (
	"context"
	"slices"
	"testing"

	"github.com/abm9111/tailkeeper/internal/registry"
)

// wantTools is the complete M1 surface. A tool added or removed without updating
// this list (and docs/tools.md) fails the build.
var wantTools = []string{
	"acl_diff", "acl_get", "acl_history", "acl_test", "acl_validate", "audit_log", "contacts_get", "device_get", "device_invite_get", "device_invites_list",
	"device_posture_attributes", "device_routes", "device_set_tags", "devices_list", "dns_get", "key_get", "keys_list",
	"log_streaming_get", "network_flow_logs", "oauth_app_get", "oauth_apps_list", "plan_apply", "plan_status",
	"posture_integration_get", "posture_integrations_list", "service_get", "services_list",
	"settings_get", "user_get", "user_invite_get", "user_invites_list", "users_list",
	"webhook_get", "webhooks_list", "tailkeeper_info", "security_scan",
	"local_dns_query", "local_dns_status", "local_funnel_status", "local_ip", "local_lock_status",
	"local_metrics", "local_netcheck", "local_ping", "local_prefs", "local_serve_status",
	"local_status", "local_syspolicy", "local_version", "local_whoami", "local_whois",
}

func TestRegisterAll(t *testing.T) {
	reg := newRegistry(t)
	var got []string
	tiers := map[registry.Tier]int{}
	for _, tool := range reg.All() {
		got = append(got, tool.Meta.Name)
		tiers[tool.Meta.Tier]++
		if tool.InputSchema.Type != "object" {
			t.Errorf("%s: input schema type %q, want object", tool.Meta.Name, tool.InputSchema.Type)
		}
	}
	want := slices.Clone(wantTools)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("registered tools differ:\n got %v\nwant %v", got, want)
	}
	if tiers[registry.TierRead] != 32 || tiers[registry.TierLocal] != 16 || tiers[registry.TierOffline] != 1 || tiers[registry.TierReversible] != 1 || tiers[registry.TierEscalation] != 1 || len(tiers) != 5 {
		t.Fatalf("tiers = %v, want 32 read, 16 local, 1 offline, 1 reversible and 1 escalation", tiers)
	}
}

func TestReadsProfileHidesAlphaUnlessEnabled(t *testing.T) {
	reg := newRegistry(t)
	without, err := reg.Profile("reads", false)
	if err != nil {
		t.Fatal(err)
	}
	with, err := reg.Profile("reads", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(without) != 47 || len(with) != 49 {
		t.Fatalf("reads profile: %d tools without alpha, %d with; want 47 and 49", len(without), len(with))
	}
	for _, tool := range without {
		if tool.Meta.Stage == registry.StageAlpha {
			t.Errorf("alpha tool %s advertised without enableAlpha", tool.Meta.Name)
		}
	}
}

func TestEveryUntrustedStringIsDeclared(t *testing.T) {
	// Tools whose output carries names chosen by tailnet members must declare at
	// least one untrusted field, or the MCP layer will not warn the model.
	reg := newRegistry(t)
	for _, name := range []string{"devices_list", "device_get", "users_list", "audit_log", "keys_list",
		"webhooks_list", "local_status", "local_whois", "local_syspolicy", "local_serve_status"} {
		tool, _ := reg.Get(name)
		if len(tool.UntrustedFields) == 0 {
			t.Errorf("%s declares no untrusted output fields", name)
		}
	}
}

type snapshotWriteIn struct{}

type snapshotWriteOut struct {
	Status string `json:"status"`
}

// TestM072RegistrySnapshotUnchangedForReads records the reads profile (every
// read, local and offline tool, alpha included) as it stands in 0.7.2, so a
// change that renames, re-tiers or removes a read tool is visible even before
// the write tools of M2 arrive. It also proves that a plan-gated write tool,
// registered in the same registry, never enters the reads profile.
func TestM072RegistrySnapshotUnchangedForReads(t *testing.T) {
	reg := newRegistry(t)
	if err := reg.Add(registry.Define(registry.Meta{
		Name: "zz_write_probe", Area: "zz", Verb: "write-probe", Summary: "Change a device through a plan.",
		Tier: registry.TierEscalation, Stage: registry.StageGA, Credential: registry.CredWrite,
		Plans: true, Scopes: []string{"devices:core"}, Operations: []string{"POST /device/{id}/tags"},
		Title: "Change a device",
	}, func(context.Context, *registry.Env, snapshotWriteIn) (snapshotWriteOut, error) {
		return snapshotWriteOut{}, nil
	})); err != nil {
		t.Fatal(err)
	}
	want := map[string]registry.Tier{
		"acl_diff": "read", "acl_get": "read", "acl_history": "read", "acl_test": "read",
		"acl_validate": "read", "audit_log": "read", "contacts_get": "read", "device_get": "read",
		"device_invite_get": "read", "device_invites_list": "read", "device_posture_attributes": "read",
		"device_routes": "read", "devices_list": "read", "dns_get": "read", "key_get": "read",
		"keys_list": "read", "local_dns_query": "local", "local_dns_status": "local",
		"local_funnel_status": "local", "local_ip": "local", "local_lock_status": "local",
		"local_metrics": "local", "local_netcheck": "local", "local_ping": "local", "local_prefs": "local",
		"local_serve_status": "local", "local_status": "local", "local_syspolicy": "local",
		"local_version": "local", "local_whoami": "local", "local_whois": "local",
		"log_streaming_get": "read", "network_flow_logs": "read", "oauth_app_get": "read",
		"oauth_apps_list": "read", "plan_status": "local", "posture_integration_get": "read", "posture_integrations_list": "read",
		"security_scan": "read", "service_get": "read", "services_list": "read", "settings_get": "read",
		"tailkeeper_info": "offline", "user_get": "read", "user_invite_get": "read",
		"user_invites_list": "read", "users_list": "read", "webhook_get": "read", "webhooks_list": "read",
	}
	for _, writeEnabled := range []bool{false, true} {
		list, err := reg.ProfileWith("reads", true, writeEnabled)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]registry.Tier{}
		for _, tool := range list {
			if tool.Meta.Name == "zz_write_probe" {
				t.Errorf("the reads profile advertises a write tool (writeEnabled=%v)", writeEnabled)
			}
			got[tool.Meta.Name] = tool.Meta.Tier
		}
		for name, tier := range want {
			gotTier, ok := got[name]
			if !ok {
				t.Errorf("%s is no longer in the reads profile (writeEnabled=%v)", name, writeEnabled)
				continue
			}
			if gotTier != tier {
				t.Errorf("%s is %s, the 0.7.2 snapshot says %s", name, gotTier, tier)
			}
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				t.Errorf("%s is new in the reads profile; the 0.7.2 snapshot must be extended deliberately", name)
			}
		}
	}
}
