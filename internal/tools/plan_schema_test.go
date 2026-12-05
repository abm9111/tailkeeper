package tools_test

import (
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/registry"
)

// Both tools name approval_pending where an agent reads: the summary of the tool and the
// schema of its status. plan_status also names denied, which the store has reported since the
// deny became final.
func TestPlanApplyOutputSchemaNamesApprovalPending(t *testing.T) {
	reg := newRegistry(t)
	apply, ok := reg.Get("plan_apply")
	if !ok {
		t.Fatal("plan_apply is not registered")
	}
	status, ok := reg.Get("plan_status")
	if !ok {
		t.Fatal("plan_status is not registered")
	}
	for _, c := range []struct {
		tool  registry.Tool
		words []string
	}{
		{apply, []string{"applied", "failed", "outcome_unknown", "approval_pending"}},
		{status, []string{"pending", "approval_pending", "applied", "failed", "outcome_unknown", "denied", "expired", "used"}},
	} {
		property := c.tool.OutputSchema.Properties["status"]
		if property == nil {
			t.Fatalf("%s has no status property in its output schema", c.tool.Meta.Name)
		}
		for _, w := range c.words {
			if !strings.Contains(property.Description, w) {
				t.Errorf("%s status schema %q does not name %s", c.tool.Meta.Name, property.Description, w)
			}
		}
		if !strings.Contains(c.tool.Meta.Summary, "approval_pending") {
			t.Errorf("%s summary %q does not mention approval_pending", c.tool.Meta.Name, c.tool.Meta.Summary)
		}
	}
	if apply.OutputSchema.Properties["message"] == nil {
		t.Error("plan_apply's output schema has no message property")
	}
	if status.OutputSchema.Properties["lastAttempt"] == nil {
		t.Error("plan_status's output schema has no lastAttempt property")
	}
}
