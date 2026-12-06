package plan_test

import (
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/plan"
)

// A tag is tag: and 1 to 64 characters of a-z, 0-9 or -, and both edges of the
// length are pinned: 64 is the longest the planner, the stored-plan check and
// the helper's parser all accept, and 65 is the first one they all refuse.
func TestValidTagBoundaries(t *testing.T) {
	if plan.MaxTags != 32 || plan.MaxTagName != 64 {
		t.Fatalf("MaxTags = %d and MaxTagName = %d, want 32 and 64", plan.MaxTags, plan.MaxTagName)
	}
	named := func(length int) string { return "tag:" + strings.Repeat("a", length) }
	for _, c := range []struct {
		name string
		tag  string
		want bool
	}{
		{"one character", named(1), true},
		{"63 characters", named(63), true},
		{"64 characters", named(64), true},
		{"65 characters", named(65), false},
		{"digits and hyphens", "tag:2nd-build", true},
		{"empty name", "tag:", false},
		{"empty string", "", false},
		{"upper case", "tag:A", false},
		{"upper case after a lower case letter", "tag:aB", false},
		{"upper case prefix", "TAG:a", false},
		{"underscore", "tag:ci_bot", false},
		{"no prefix", "ci-bot", false},
		{"space", "tag:a b", false},
		{"comma", "tag:a,b", false},
		{"second colon", "tag:a:b", false},
		{"dot", "tag:a.b", false},
		{"non-ASCII letter", "tag:ü", false},
		{"newline at the end", "tag:a\n", false},
		{"64 characters then a space", named(64) + " ", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := plan.ValidTag(c.tag); got != c.want {
				t.Errorf("ValidTag(%q) = %v, want %v", c.tag, got, c.want)
			}
		})
	}
}
