//go:build darwin

package approver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
)

// CheckHelper verifies the running helper by pid before Go hands it a socket
// (R8): the designated requirement must match and, when asked, the hardened
// runtime flag must be set.
func CheckHelper(ctx context.Context, pid int, want Expect, run Runner) error {
	return checkHelper(ctx, pid, want, run)
}

// CheckBundle verifies the helper app at path without running it: its signature
// must satisfy the Developer ID requirement for teamID and HelperIdentifier, the
// verification is strict, and the hardened runtime is required. Doctor and setup
// use it; the live helper is checked by pid with CheckHelper.
func CheckBundle(ctx context.Context, path, teamID string) error {
	requirement, err := HelperRequirement(teamID, HelperIdentifier)
	if err != nil {
		return err
	}
	return checkBundle(ctx, path, Expect{Requirement: requirement}, ExecRunner)
}

// TeamIDOf reads the Team ID the helper app at path was signed with, for setup to
// pin on first use.
func TeamIDOf(ctx context.Context, path string) (string, error) {
	return readTeamID(ctx, path, ExecRunner)
}

// ExecRunner runs one code-signing command with an empty environment and an
// absolute path, so the check cannot be redirected by PATH or DYLD_* variables.
// A command that ran and exited non-zero is not a runner error: its exit code
// is returned with a nil error.
func ExecRunner(ctx context.Context, path string, args []string) ([]byte, []byte, int, error) {
	if !filepath.IsAbs(path) {
		return nil, nil, 0, fmt.Errorf("code-signing runner: %q is not an absolute path", path)
	}
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: the path is absolute and the argument list is fixed by the caller; no shell runs
	cmd.Env = []string{}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return stdout.Bytes(), stderr.Bytes(), exit.ExitCode(), nil
		}
		return stdout.Bytes(), stderr.Bytes(), 0, err
	}
	return stdout.Bytes(), stderr.Bytes(), 0, nil
}
