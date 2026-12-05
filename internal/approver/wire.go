// Frame codec for the Go-helper protocol (R11): a 4-byte big-endian length and
// then one canonical JSON object. The helper speaks the same bytes (Task 5), and
// both sides refuse a kind the other side does not know.
package approver

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// Kind is one message kind of the protocol (R11). The set is closed.
type Kind string

// The message kinds both sides know (R11).
const (
	KindHello      Kind = "hello"
	KindApprove    Kind = "approve"
	KindResult     Kind = "result"
	KindCancel     Kind = "cancel"
	KindPublicKeys Kind = "public_keys"
	KindSetup      Kind = "setup"
	KindAuditQuery Kind = "audit_query"
	KindAuditReply Kind = "audit_reply"
)

// MaxFrame is the largest payload one frame may carry, before the 4-byte length
// prefix (R11).
const MaxFrame = 64 << 10

// Frame is one wire message: its kind and the body that kind defines, as JSON.
type Frame struct {
	Kind Kind
	Body json.RawMessage
}

// known reports whether k is one of the message kinds (R11).
func (k Kind) known() bool {
	switch k {
	case KindHello, KindApprove, KindResult, KindCancel, KindPublicKeys, KindSetup, KindAuditQuery, KindAuditReply:
		return true
	}
	return false
}

// Encode returns one frame: a 4-byte big-endian length, then the canonical
// object {"body":…,"kind":…} (R11). An unknown kind, a body that cannot be
// encoded, or a frame over MaxFrame is refused.
func Encode(f Frame) ([]byte, error) {
	if !f.Kind.known() {
		return nil, wireError("the kind " + string(f.Kind) + " is not one tailkeeper knows")
	}
	payload, err := plan.Canonical(struct {
		Body json.RawMessage `json:"body"`
		Kind Kind            `json:"kind"`
	}{Body: f.Body, Kind: f.Kind})
	if err != nil {
		return nil, tkerr.Wrap(tkerr.Internal, err, "approver wire: the frame body cannot be encoded",
			helperProtocolHint)
	}
	if len(payload) > MaxFrame {
		return nil, sizeError(uint64(len(payload)))
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload))) //nolint:gosec // G115: the length was just bounded by MaxFrame, which fits a uint32
	copy(frame[4:], payload)
	return frame, nil
}

// Decode reads exactly one frame: the length must match the bytes that follow,
// no more and no fewer, the payload must be exactly canonical JSON, and the kind
// must be one both sides know (R11).
func Decode(frame []byte) (Frame, error) {
	if len(frame) < 4 {
		return Frame{}, wireError("the frame is shorter than its length prefix")
	}
	length := binary.BigEndian.Uint32(frame[:4])
	if length > MaxFrame {
		return Frame{}, sizeError(uint64(length))
	}
	if uint64(len(frame)) < 4+uint64(length) {
		return Frame{}, wireError("the frame ends before its length says")
	}
	if uint64(len(frame)) > 4+uint64(length) {
		return Frame{}, wireError("the frame has bytes after it")
	}
	return decodePayload(frame[4 : 4+length])
}

// decodePayload reads the JSON object a frame carries and refuses an unknown
// field, a second value and an unknown kind.
func decodePayload(payload []byte) (Frame, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var wire struct {
		Body json.RawMessage `json:"body"`
		Kind Kind            `json:"kind"`
	}
	if err := decoder.Decode(&wire); err != nil {
		return Frame{}, wireError("the frame is not a JSON object with a kind and a body")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Frame{}, wireError("the frame holds more than one JSON value")
	}
	if !wire.Kind.known() {
		return Frame{}, wireError("the kind " + string(wire.Kind) + " is not one tailkeeper knows")
	}
	// The frame must be exactly the canonical encoding of what it carries: a
	// duplicate key (which encoding/json resolves to the last value), a key
	// spelled with another case (which encoding/json matches anyway), a space,
	// invalid UTF-8 (which encoding/json replaces) and an unknown member all
	// change the re-encoding, so none of them can pass as the bytes the helper
	// wrote.
	canonical, err := plan.Canonical(struct {
		Body json.RawMessage `json:"body"`
		Kind Kind            `json:"kind"`
	}{Body: wire.Body, Kind: wire.Kind})
	if err != nil {
		return Frame{}, wireError("the frame is not canonical JSON")
	}
	if !bytes.Equal(canonical, payload) {
		return Frame{}, wireError("the frame is not canonical JSON")
	}
	return Frame{Kind: wire.Kind, Body: wire.Body}, nil
}

// ReadFrame reads one frame from r and leaves whatever follows it unread (R11).
// A stream that ends inside a frame, or a length over MaxFrame, is an error.
func ReadFrame(r io.Reader) (Frame, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return Frame{}, tkerr.Wrap(tkerr.Internal, err, "approver wire: the frame ended before its length prefix",
			helperProtocolHint)
	}
	length := binary.BigEndian.Uint32(prefix[:])
	// The limit is checked before make: a peer that announces 4 GiB must not make
	// Go reserve it, and one that announces MaxFrame+1 must not be read at all.
	if length > MaxFrame {
		return Frame{}, sizeError(uint64(length))
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, tkerr.Wrap(tkerr.Internal, err, "approver wire: the frame ended before its body",
			helperProtocolHint)
	}
	return decodePayload(payload)
}

// WriteFrame writes one frame to w.
func WriteFrame(w io.Writer, f Frame) error {
	frame, err := Encode(f)
	if err != nil {
		return err
	}
	if _, err := w.Write(frame); err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "approver wire: the frame cannot be written", helperProtocolHint)
	}
	return nil
}

// helperProtocolHint names the helper protocol in every wire refusal, so a
// reader knows the failure is in the frame exchange rather than the plan.
const helperProtocolHint = "check that the Touch ID helper speaks the same protocol, then reconnect"

// wireError is a frame this side cannot read. The content is refused with
// internal_error: a frame that does not follow the protocol is not a plan, and
// plan_invalid would blame the plan for a broken connection.
func wireError(message string) error {
	return tkerr.New(tkerr.Internal, "approver wire: "+message, helperProtocolHint)
}

// sizeError is the one refusal for a frame over MaxFrame. It names the
// announced payload count, so a size refusal is distinguishable from a short
// read even when the body never arrived (R11).
func sizeError(announced uint64) error {
	return wireError(fmt.Sprintf("the frame announces %d bytes, over the 64 KiB limit", announced))
}
