package app

import (
	"fmt"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// policyRefusal is the refusal checkSetupPolicy returned, or a failed test.
func policyRefusal(t *testing.T, err error) *tkerr.Error {
	t.Helper()
	if err == nil {
		t.Fatal("the policy was accepted, want a refusal")
	}
	return tkerr.From(err)
}

// Tag names are compared exactly as Tailscale stores them (R3-04). A spelling that differs from
// tag:tailkeeper, or from a chosen tag, only in letter case is refused by name: tailkeeper
// cannot tell from the policy text whether Tailscale reads two spellings as one tag, so it
// accepts nothing it cannot model, whether the variant is an owner, an entry or sits beside
// the exact spelling.
func TestSetupPolicyRefusesACaseVariantOwner(t *testing.T) {
	for _, c := range []struct {
		name    string
		owners  map[string][]string
		chosen  []string
		variant string
	}{
		{"variant as the only owner",
			map[string][]string{"tag:tailkeeper": {"autogroup:admin"}, "tag:a": {"tag:TAILKEEPER"}},
			[]string{"tag:a"}, "tag:TAILKEEPER"},
		{"variant beside the exact spelling",
			map[string][]string{"tag:tailkeeper": {"autogroup:admin"}, "tag:a": {"tag:tailkeeper", "tag:TailKeeper"}},
			[]string{"tag:a"}, "tag:TailKeeper"},
		{"variant as an entry",
			map[string][]string{"tag:tailkeeper": {"autogroup:admin"}, "tag:TAILKEEPER": {"autogroup:admin"}, "tag:a": {"tag:tailkeeper"}},
			[]string{"tag:a"}, "tag:TAILKEEPER"},
		{"variant of a chosen tag",
			map[string][]string{"tag:tailkeeper": {"autogroup:admin"}, "tag:a": {"tag:tailkeeper"}, "tag:A": {"tag:tailkeeper"}},
			[]string{"tag:a"}, "tag:A"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := policyRefusal(t, checkSetupPolicy(c.owners, c.chosen))
			if e.Code != tkerr.ValidationFailed {
				t.Errorf("code = %s, want %s", e.Code, tkerr.ValidationFailed)
			}
			for _, want := range []string{c.variant, "letter case", "cannot tell whether Tailscale reads them as one tag"} {
				if !strings.Contains(e.Message, want) {
					t.Errorf("message %q lacks %q", e.Message, want)
				}
			}
		})
	}
	exact := map[string][]string{"tag:tailkeeper": {"autogroup:admin"}, "tag:a": {"tag:tailkeeper"}, "tag:other": {"group:eng"}}
	if err := checkSetupPolicy(exact, []string{"tag:a"}); err != nil {
		t.Errorf("a policy with exact spellings: %v", err)
	}
}

// Ownership is computed through tags (R3-04): a tag whose owners list a tag that tag:tailkeeper
// owns is owned too, and the owned set must equal the chosen set exactly. A tag owned that way
// and not chosen is refused with the tag it is reached through, and one that is chosen is
// accepted.
func TestSetupPolicyCountsNestedOwnership(t *testing.T) {
	owners := map[string][]string{
		"tag:tailkeeper": {"autogroup:admin"},
		"tag:a":          {"tag:tailkeeper"},
		"tag:b":          {"tag:a"},
		"tag:c":          {"tag:b"},
		"tag:z":          {"group:eng"},
	}
	e := policyRefusal(t, checkSetupPolicy(owners, []string{"tag:a"}))
	if !strings.Contains(e.Message, "tag:tailkeeper also owns tag:b (through tag:a), tag:c (through tag:b), which were not chosen") {
		t.Errorf("message %q does not name the nested tags with the tag each is reached through", e.Message)
	}
	if !strings.Contains(e.Hint, "remove tag:a from the owners of tag:b, tag:b from the owners of tag:c, or choose them too") {
		t.Errorf("hint %q does not say which owner entries to remove", e.Hint)
	}
	if err := checkSetupPolicy(owners, []string{"tag:a", "tag:b", "tag:c"}); err != nil {
		t.Errorf("a policy whose nested tags are all chosen: %v", err)
	}
	if e := policyRefusal(t, checkSetupPolicy(owners, []string{"tag:b", "tag:c"})); !strings.Contains(e.Message, "tag:tailkeeper also owns tag:a, which were not chosen") {
		t.Errorf("message %q does not refuse tag:a, which the chosen tags are owned through", e.Message)
	}
	if e := policyRefusal(t, checkSetupPolicy(owners, []string{"tag:z"})); !strings.Contains(e.Message, "the policy does not let tag:tailkeeper own tag:z") {
		t.Errorf("message %q does not refuse a chosen tag the tag:tailkeeper chain does not reach", e.Message)
	}
	cycle := map[string][]string{
		"tag:tailkeeper": {"autogroup:admin"},
		"tag:a":          {"tag:tailkeeper", "tag:b"},
		"tag:b":          {"tag:a"},
	}
	if err := checkSetupPolicy(cycle, []string{"tag:a", "tag:b"}); err != nil {
		t.Errorf("a policy whose owners point at each other: %v", err)
	}
}

func TestOwnedTagsTieBreakingCyclesAndDeepChain(t *testing.T) {
	t.Run("diamond, duplicates, mutual cycle, and self-loop", func(t *testing.T) {
		owners := map[string][]string{
			"tag:tailkeeper": {"autogroup:admin", "tag:tailkeeper"},
			"tag:m":          {"tag:tailkeeper", "tag:tailkeeper"},
			"tag:a":          {"tag:tailkeeper"},
			"tag:leaf":       {"tag:m", "tag:a", "tag:a"},
			"tag:deep":       {"tag:leaf", "tag:m"},
			"tag:self":       {"tag:self", "tag:leaf"},
			"tag:c1":         {"tag:a", "tag:c2"},
			"tag:c2":         {"tag:c1"},
		}
		got := ownedTags(owners)
		if _, hasSelf := got["tag:tailkeeper"]; hasSelf {
			t.Fatal("tag:tailkeeper must not appear in ownedTags")
		}
		want := map[string]string{
			"tag:a":    "tag:tailkeeper",
			"tag:m":    "tag:tailkeeper",
			"tag:leaf": "tag:a",
			"tag:deep": "tag:m",
			"tag:self": "tag:leaf",
			"tag:c1":   "tag:a",
			"tag:c2":   "tag:c1",
		}
		if len(got) != len(want) {
			t.Fatalf("got %d entries (%v), want %d (%v)", len(got), got, len(want), want)
		}
		for tag, parent := range want {
			if got[tag] != parent {
				t.Errorf("via[%s] = %q, want %q", tag, got[tag], parent)
			}
		}
	})

	t.Run("4000-deep chain maps every tag to its predecessor", func(t *testing.T) {
		const depth = 4000
		owners := make(map[string][]string, depth+1)
		owners["tag:tailkeeper"] = []string{"autogroup:admin"}
		prev := "tag:tailkeeper"
		for i := range depth {
			tag := fmt.Sprintf("tag:n%04d", i)
			owners[tag] = []string{prev}
			prev = tag
		}
		got := ownedTags(owners)
		if len(got) != depth {
			t.Fatalf("len(got) = %d, want %d", len(got), depth)
		}
		prev = "tag:tailkeeper"
		for i := range depth {
			tag := fmt.Sprintf("tag:n%04d", i)
			if got[tag] != prev {
				t.Fatalf("via[%s] = %q, want %q", tag, got[tag], prev)
			}
			prev = tag
		}
	})
}
