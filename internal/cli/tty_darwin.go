//go:build darwin

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// realTerminal reports whether f is a terminal, by asking the kernel for its
// terminal settings. A pipe or a regular file is not one, whatever its mode bits
// say.
func realTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}

// openControllingTerminal opens the terminal the process was started from, so a
// confirmation is read from the person and never from a pipe.
func openControllingTerminal() (*os.File, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}
