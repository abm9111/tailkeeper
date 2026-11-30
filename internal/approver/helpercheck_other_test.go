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
