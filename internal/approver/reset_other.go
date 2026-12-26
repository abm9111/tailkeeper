//go:build !windows

package approver

import (
	"errors"
	"syscall"
)

// connReset reports a connection the peer reset.
func connReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}
