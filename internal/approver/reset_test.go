package approver

import (
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// resetConn accepts every write and answers every read with a reset, as a Windows
// loopback does once the peer closed before Go's hello reached it.
type resetConn struct{ net.Conn }

func (resetConn) Write(p []byte) (int, error) { return len(p), nil }
func (resetConn) Read([]byte) (int, error) {
	return 0, &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", syscall.ECONNRESET)}
}
func (resetConn) SetDeadline(t time.Time) error      { return nil }
func (resetConn) SetReadDeadline(t time.Time) error  { return nil }
func (resetConn) SetWriteDeadline(t time.Time) error { return nil }

// A helper that closed before answering hello is approval_denied naming the close,
// whether the stream ends (EOF) or the peer resets it.
func TestHandshakeReadsAResetAsAClosedHelper(t *testing.T) {
	_, err := Handshake(resetConn{}, Timing{})
	e := tkerr.From(err)
	if e.Code != tkerr.ApprovalDenied || !strings.Contains(e.Message, "closed the connection without answering hello") {
		t.Fatalf("Handshake = %v, want approval_denied naming the closed hello", err)
	}
}
