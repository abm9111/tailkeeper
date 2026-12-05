//go:build !windows

package mcpserver

import (
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/registry"
)

// A write tool the server hides because the context has no write route says how to get one:
// a write credential in the configuration, or on a Mac the Touch ID approver that setup_writes
// sets up. The sentence used to name only the credential.
func TestHiddenReasonForAWriteToolNamesBothWriteRoutes(t *testing.T) {
	meta := registry.Meta{Name: "zz_write_probe", Tier: registry.TierEscalation, Plans: true}
	got := hiddenReason(meta, Options{Profile: "core"}, false)
	for _, want := range []string{"no write route", "credentials.write", "Touch ID approver", "setup_writes"} {
		if !strings.Contains(got, want) {
			t.Errorf("reason %q does not say %q", got, want)
		}
	}
	if enabled := hiddenReason(meta, Options{Profile: "core"}, true); strings.Contains(enabled, "no write route") {
		t.Errorf("reason %q blames a missing write route although one is configured", enabled)
	}
}
