//go:build !darwin && !linux && !windows

package cli

import "os"

// realTerminal reports whether f is a character device. Other platforms have no
// terminal ioctl here; this is the check the code used before it asked the kernel.
func realTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// openControllingTerminal opens the terminal the process was started from.
func openControllingTerminal() (*os.File, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}
