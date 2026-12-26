//go:build !darwin

package approver

import (
	"context"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// The helper is a macOS app: every other system's launcher refuses, and starts
// nothing.
func TestLauncherRefusesOffMac(t *testing.T) {
	for _, mode := range []Mode{ModeApprove, ModeSetup} {
		proc, err := NewExecLauncher("/Applications/tailkeeper Approver.app", "ABCDE12345").Start(context.Background(), mode)
		_ = requireCode(t, err, tkerr.UnsupportedTarget)
		if proc != nil {
			t.Fatalf("Start(%s) returned a process off macOS", mode)
		}
	}
}
