//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// realTerminal reports whether f is a console, by asking for its console mode. A
// pipe is not one.
func realTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

// openControllingTerminal opens the console input the process was started from,
// so a confirmation is read from the person and never from a pipe.
func openControllingTerminal() (*os.File, error) {
	return os.OpenFile("CONIN$", os.O_RDONLY, 0)
}
