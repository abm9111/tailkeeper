//go:build windows

package executor

import "os/exec"

// setProcessGroup is the POSIX process group's place on Windows, which has no
// process groups: the child is killed on its own.
func setProcessGroup(*exec.Cmd) {}

// killProcessGroup ends the child. Windows has no process group to kill, so a
// grandchild it started outlives it until WaitDelay closes the pipes.
func killProcessGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
