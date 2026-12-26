package docsgen

import (
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/registry"
)

// The line under a plan-gated tool names both ways to approve its receipt: the owner's
// signature on the command line, and the Touch ID helper's window once the approver is set up.
// It used to name only the signature.
func TestPlanToolsLineNamesTheTouchIDRoute(t *testing.T) {
	var b strings.Builder
	writeLines(&b, registry.Meta{Plans: true})
	got := b.String()
	for _, want := range []string{"`tailkeeper plan sign`", "`tailkeeper plan apply`", "`plan_apply`", "Touch ID approver"} {
		if !strings.Contains(got, want) {
			t.Errorf("the plan line %q does not name %s", got, want)
		}
	}
}
