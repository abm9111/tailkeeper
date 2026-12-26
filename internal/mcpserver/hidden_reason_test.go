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
	got := hiddenReason(meta, Options{Profile: "core"}, writeRoute{})
	for _, want := range []string{"no write route", "credentials.write", "Touch ID approver", "setup_writes"} {
		if !strings.Contains(got, want) {
			t.Errorf("reason %q does not say %q", got, want)
		}
	}
	if enabled := hiddenReason(meta, Options{Profile: "core"}, writeRoute{ok: true}); strings.Contains(enabled, "no write route") {
		t.Errorf("reason %q blames a missing write route although one is configured", enabled)
	}
}

// A write tool the server hides because the approver cannot be used here names the gap and
// the way out, not the missing credential: a pin to make with setup_writes on a Mac, or the
// platform that cannot run the helper (R3-03).
func TestHiddenReasonNamesAnApproverThatCannotRun(t *testing.T) {
	meta := registry.Meta{Name: "zz_write_probe", Tier: registry.TierEscalation, Plans: true}
	for _, gap := range []string{"run setup_writes on a Mac first", "the Touch ID helper runs on macOS only"} {
		got := hiddenReason(meta, Options{Profile: "core"}, writeRoute{gap: gap})
		if !strings.Contains(got, "Touch ID approver") || !strings.Contains(got, gap) {
			t.Errorf("reason %q does not name the approver and its gap %q", got, gap)
		}
		if strings.Contains(got, "no write route is configured") {
			t.Errorf("reason %q says no route is configured although an approver is", got)
		}
	}
}
