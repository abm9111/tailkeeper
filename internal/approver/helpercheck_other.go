//go:build !darwin

package approver

import (
	"context"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// CheckHelper refuses on every system that cannot run the signed macOS
// helper: there is no code-signing check to make, and the SSH-signature
// approver is the route elsewhere.
func CheckHelper(_ context.Context, _ int, _ Expect, _ Runner) error {
	return tkerr.New(tkerr.UnsupportedTarget, "the Touch ID helper can only be checked on macOS",
		"use macOS, or approve the plan with the SSH-signature approver")
}

// CheckBundle refuses on every system that cannot run the signed macOS helper.
func CheckBundle(_ context.Context, _, _ string) error {
	return tkerr.New(tkerr.UnsupportedTarget, "the Touch ID helper can only be checked on macOS",
		"use macOS, or approve the plan with the SSH-signature approver")
}

// TeamIDOf refuses on every system that cannot run the signed macOS helper.
func TeamIDOf(_ context.Context, _ string) (string, error) {
	return "", tkerr.New(tkerr.UnsupportedTarget, "the Touch ID helper can only be checked on macOS",
		"use macOS, or approve the plan with the SSH-signature approver")
}
