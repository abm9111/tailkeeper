package approver

import (
	"errors"
	"syscall"
)

// connReset reports a connection the peer reset or aborted. Windows reports these
// as Winsock codes, which syscall.ECONNRESET (an invented value there) never matches:
// a helper that closed before Go's hello was written reads back as WSAECONNRESET.
func connReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.WSAECONNRESET) ||
		errors.Is(err, syscall.WSAECONNABORTED)
}
