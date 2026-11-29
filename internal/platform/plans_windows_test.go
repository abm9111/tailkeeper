//go:build windows

package platform

import (
	"strings"
	"testing"
)

// Windows does not support plans in this slice, and says why in one line.
func TestWindowsDoesNotSupportPlans(t *testing.T) {
	if Plans {
		t.Fatal("Plans is true on Windows")
	}
	if !strings.Contains(PlansReason, "Windows") {
		t.Errorf("PlansReason = %q, want it to name Windows", PlansReason)
	}
}
