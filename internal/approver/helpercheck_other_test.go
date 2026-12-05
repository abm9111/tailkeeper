//go:build !darwin

package approver

import (
	"context"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// CheckHelper is macOS-only: every other system refuses before it runs
// codesign, rather than pretending a helper can be verified there.
func TestCheckHelperUnsupportedElsewhere(t *testing.T) {
	err := CheckHelper(context.Background(), 4242,
		Expect{Requirement: `identifier "dev.example.helper"`, AllowUnhardened: false}, nil)
	_ = requireCode(t, err, tkerr.UnsupportedTarget)
}

// The bundle check and the Team ID read are macOS-only too: every other system
// refuses before it runs codesign.
func TestBundleChecksRefuseOffMac(t *testing.T) {
	_ = requireCode(t, CheckBundle(context.Background(), "/Applications/tailkeeper Approver.app", "ABCDE12345"), tkerr.UnsupportedTarget)
	teamID, err := TeamIDOf(context.Background(), "/Applications/tailkeeper Approver.app")
	_ = requireCode(t, err, tkerr.UnsupportedTarget)
	if teamID != "" {
		t.Fatalf("TeamIDOf = %q, want no Team ID", teamID)
	}
}
