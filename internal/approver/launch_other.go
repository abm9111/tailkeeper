//go:build !darwin

package approver

import (
	"context"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// refusingLauncher is the launcher of every system that cannot run the signed
// macOS helper.
type refusingLauncher struct{}

// NewExecLauncher returns a launcher that refuses: the helper is a macOS app, and
// the SSH-signature approver is the route elsewhere.
func NewExecLauncher(_, _ string) Launcher { return refusingLauncher{} }

// Start refuses with unsupported_target.
func (refusingLauncher) Start(_ context.Context, _ Mode) (*Process, error) {
	return nil, tkerr.New(tkerr.UnsupportedTarget, "the Touch ID helper can only be started on macOS",
		"use macOS, or approve the plan with the SSH-signature approver")
}
