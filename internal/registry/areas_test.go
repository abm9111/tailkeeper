package registry

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

type areaTestIn struct{}
type areaTestOut struct {
	OK bool `json:"ok"`
}

func areaTool(name, area, verb string, tier Tier, stage Stage) Tool {
	cred := CredNone
	var scopes []string
	if tier == TierRead {
		cred = CredRead
		scopes = []string{"devices:core:read"}
	}
	return Define(Meta{
		Name: name, Area: area, Verb: verb, Summary: "area test tool",
		Tier: tier, Stage: stage, Credential: cred, Scopes: scopes,
	}, func(context.Context, *Env, areaTestIn) (areaTestOut, error) {
		return areaTestOut{OK: true}, nil
	})
}

func areaTestRegistry() *Registry {
	reg := New()
	reg.MustAdd(
		areaTool("acl_get", "acl", "get", TierRead, StageGA),
		areaTool("acl_test", "acl", "test", TierRead, StageGA),
		areaTool("dns_get", "dns", "get", TierRead, StageGA),
		areaTool("oauth_list", "oauth-apps", "list", TierRead, StageAlpha),
		areaTool("self_info", "self", "info", TierOffline, StageGA),
	)
	return reg
}

func TestAreasSortedAndUnique(t *testing.T) {
	got := areaTestRegistry().Areas()
	want := []string{"acl", "dns", "oauth-apps", "self"}
	if !slices.Equal(got, want) {
		t.Fatalf("Areas() = %v, want %v", got, want)
	}
}

func TestProfileFilteredLiteralAndMatchesProfileWith(t *testing.T) {
	reg := areaTestRegistry()
	base, err := reg.ProfileWith("reads", false, false)
	if err != nil {
		t.Fatal(err)
	}
	same, err := reg.ProfileFiltered("reads", false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(base) != len(same) {
		t.Fatalf("nil areas returned %d tools, want %d", len(same), len(base))
	}
	filtered, err := reg.ProfileFiltered("reads", false, false, []string{"acl"})
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 2 || filtered[0].Meta.Name != "acl_get" || filtered[1].Meta.Name != "acl_test" {
		t.Fatalf("filtered = %v, want strictly [acl_get acl_test] without self_info", filtered)
	}
	empty, err := reg.ProfileFiltered("reads", false, false, []string{"oauth-apps"})
	if err != nil {
		t.Fatalf("zero-match should return empty slice without error: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("got %d tools for alpha area without enableAlpha, want 0", len(empty))
	}
}

func TestProfileFilteredRejectsBadAreas(t *testing.T) {
	reg := areaTestRegistry()
	for name, tc := range map[string]struct {
		areas []string
		want  string
	}{
		"empty":     {[]string{""}, "area must not be empty; valid areas: acl, dns, oauth-apps, self"},
		"unknown":   {[]string{"bogus"}, `unknown area "bogus"; valid areas: acl, dns, oauth-apps, self`},
		"duplicate": {[]string{"acl", "acl"}, `area "acl" is listed more than once`},
	} {
		_, err := reg.ProfileFiltered("reads", false, false, tc.areas)
		e, ok := tkerr.As(err)
		if !ok || e.Code != tkerr.Usage || !strings.Contains(e.Message, tc.want) {
			t.Errorf("%s: err = %v, want usage containing %q", name, err, tc.want)
		}
	}
}
