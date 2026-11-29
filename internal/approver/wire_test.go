package approver_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// Every kind in the closed set round-trips, and the payload is the canonical
// object {"body":…,"kind":…} with keys sorted (R11).
func TestFrameRoundTrip(t *testing.T) {
	body := json.RawMessage(`{"tags":["a","b"],"n":1.0}`)
	for _, kind := range []approver.Kind{
		approver.KindHello,
		approver.KindApprove,
		approver.KindResult,
		approver.KindCancel,
		approver.KindPublicKeys,
		approver.KindAuditQuery,
		approver.KindAuditReply,
	} {
		frame, err := approver.Encode(approver.Frame{Kind: kind, Body: body})
		if err != nil {
			t.Fatalf("Encode(%q) = %v", kind, err)
		}
		if got, want := binary.BigEndian.Uint32(frame[:4]), uint32(len(frame)-4); got != want {
			t.Fatalf("%q length prefix = %d, want %d", kind, got, want)
		}
		payload := `{"body":{"n":1.0,"tags":["a","b"]},"kind":"` + string(kind) + `"}`
		if got := string(frame[4:]); got != payload {
			t.Fatalf("Encode(%q) payload = %q, want %q", kind, got, payload)
		}
		decoded, err := approver.Decode(frame)
		if err != nil {
			t.Fatalf("Decode(%q) = %v", kind, err)
		}
		if decoded.Kind != kind {
			t.Fatalf("Decode kind = %q, want %q", decoded.Kind, kind)
		}
		if got, want := string(decoded.Body), `{"n":1.0,"tags":["a","b"]}`; got != want {
			t.Fatalf("Decode body = %q, want %q", got, want)
		}
	}
}

func TestFrameRefusesOversizeShortTrailing(t *testing.T) {
	good, err := approver.Encode(approver.Frame{Kind: approver.KindHello, Body: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatalf("Encode = %v", err)
	}
	over := make([]byte, 4)
	binary.BigEndian.PutUint32(over, approver.MaxFrame+1)
	trailing := append(append([]byte{}, good...), 'x')
	for name, frame := range map[string][]byte{
		"a short length prefix":      good[:3],
		"a length over the limit":    over,
		"a body short of its length": good[:len(good)-1],
		"bytes after the frame":      trailing,
	} {
		if _, err := approver.Decode(frame); err == nil {
			t.Errorf("Decode with %s = nil error", name)
		}
	}
	big := approver.Frame{Kind: approver.KindHello, Body: json.RawMessage(`"` + strings.Repeat("a", approver.MaxFrame) + `"`)}
	if _, err := approver.Encode(big); err == nil {
		t.Error("Encode of a frame over the limit = nil error")
	}
}

func TestFrameRefusesUnknownKind(t *testing.T) {
	if _, err := approver.Encode(approver.Frame{Kind: approver.Kind("unknown"), Body: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("Encode of an unknown kind = nil error")
	}
	payload := []byte(`{"body":{},"kind":"unknown"}`)
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	_, err := approver.Decode(frame)
	e := wantCode(t, err, tkerr.PlanInvalid)
	if !strings.Contains(e.Message, "unknown") {
		t.Errorf("message %q does not name the unknown kind", e.Message)
	}
}

func TestDecodeRefusesAMalformedPayload(t *testing.T) {
	for name, payload := range map[string]string{
		"not JSON":      `{`,
		"not an object": `[]`,
		"an extra key":  `{"body":{},"kind":"hello","extra":1}`,
		"two values":    `{"body":{},"kind":"hello"}{"body":{},"kind":"hello"}`,
	} {
		frame := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(frame, uint32(len(payload)))
		copy(frame[4:], payload)
		if _, err := approver.Decode(frame); err == nil {
			t.Errorf("Decode of %s = nil error", name)
		}
	}
}

func TestEncodeRefusesABodyThatIsNotJSON(t *testing.T) {
	if _, err := approver.Encode(approver.Frame{Kind: approver.KindHello, Body: json.RawMessage{0xff}}); err == nil {
		t.Fatal("Encode of a body that is not JSON text = nil error")
	}
}

// ReadFrame reads exactly one frame and leaves the rest of the stream for the
// next call; a stream that stops inside a frame is an error.
func TestReadFrameStopsAtOneFrame(t *testing.T) {
	var buf bytes.Buffer
	for _, f := range []approver.Frame{
		{Kind: approver.KindHello, Body: json.RawMessage(`{"n":1}`)},
		{Kind: approver.KindResult, Body: json.RawMessage(`{"ok":true}`)},
	} {
		if err := approver.WriteFrame(&buf, f); err != nil {
			t.Fatalf("WriteFrame(%q) = %v", f.Kind, err)
		}
	}
	for _, want := range []approver.Kind{approver.KindHello, approver.KindResult} {
		got, err := approver.ReadFrame(&buf)
		if err != nil {
			t.Fatalf("ReadFrame = %v", err)
		}
		if got.Kind != want {
			t.Fatalf("ReadFrame kind = %q, want %q", got.Kind, want)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("%d bytes left after two frames", buf.Len())
	}
	if _, err := approver.ReadFrame(&buf); err == nil {
		t.Error("ReadFrame at the end of a stream = nil error")
	}
	short := make([]byte, 4)
	binary.BigEndian.PutUint32(short, 9)
	if _, err := approver.ReadFrame(bytes.NewReader(append(short, '{', '}'))); err == nil {
		t.Error("ReadFrame of a body that stops early = nil error")
	}
	over := make([]byte, 4)
	binary.BigEndian.PutUint32(over, approver.MaxFrame+1)
	if _, err := approver.ReadFrame(bytes.NewReader(over)); err == nil {
		t.Error("ReadFrame of a frame over the limit = nil error")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("connection closed") }

func TestWriteFrameRefusesAnUnknownKindAndAFailedWrite(t *testing.T) {
	if err := approver.WriteFrame(io.Discard, approver.Frame{Kind: approver.Kind("unknown")}); err == nil {
		t.Error("WriteFrame of an unknown kind = nil error")
	}
	err := approver.WriteFrame(failingWriter{}, approver.Frame{Kind: approver.KindHello, Body: json.RawMessage(`{}`)})
	_ = wantCode(t, err, tkerr.Internal)
}
