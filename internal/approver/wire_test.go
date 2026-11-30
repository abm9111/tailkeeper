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
	frame := prefixedFrame(payload)
	_, err := approver.Decode(frame)
	e := wantCode(t, err, tkerr.Internal)
	if !strings.Contains(e.Message, "unknown") {
		t.Errorf("message %q does not name the unknown kind", e.Message)
	}
	if !strings.Contains(e.Hint, "protocol") {
		t.Errorf("hint %q does not name the helper protocol", e.Hint)
	}
}

// prefixedFrame returns payload behind the 4-byte big-endian length prefix.
func prefixedFrame(payload []byte) []byte {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame
}

// A frame is exactly one canonical object. A duplicate key is refused rather
// than resolved to the last value, and the refusal is internal_error: the peer
// sent a frame this protocol cannot read.
func TestDecodeRefusesDuplicateKind(t *testing.T) {
	for name, payload := range map[string]string{
		"a repeated kind": `{"body":{},"kind":"hello","kind":"result"}`,
		"a repeated body": `{"body":{},"body":{"n":1},"kind":"hello"}`,
	} {
		_, err := approver.Decode(prefixedFrame([]byte(payload)))
		e := wantCode(t, err, tkerr.Internal)
		if !strings.Contains(e.Hint, "protocol") {
			t.Errorf("%s: hint %q does not name the helper protocol", name, e.Hint)
		}
	}
}

// encoding/json matches object keys to fields without regard to case, so only a
// canonical re-encoding catches a key spelled with another case.
func TestDecodeRefusesCaseVariantKeys(t *testing.T) {
	for _, payload := range map[string]string{
		"a capitalised body": `{"Body":{},"kind":"hello"}`,
		"a capitalised kind": `{"body":{},"Kind":"hello"}`,
	} {
		_, err := approver.Decode(prefixedFrame([]byte(payload)))
		_ = wantCode(t, err, tkerr.Internal)
	}
}

// Whitespace and invalid UTF-8 are not the bytes the helper encodes: the frame
// must equal the canonical encoding of what it carries.
func TestDecodeRefusesWhitespaceAndInvalidUTF8(t *testing.T) {
	for _, payload := range map[string][]byte{
		"a space":       []byte(`{"body":{}, "kind":"hello"}`),
		"a newline":     []byte("{\"body\":{},\n\"kind\":\"hello\"}"),
		"invalid UTF-8": []byte("{\"body\":\"\xff\",\"kind\":\"hello\"}"),
	} {
		_, err := approver.Decode(prefixedFrame(payload))
		_ = wantCode(t, err, tkerr.Internal)
	}
}

// countingReader counts the bytes it hands out, so a test can see how far a
// reader went before refusing.
type countingReader struct {
	data []byte
	n    int
}

func (c *countingReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	c.n += n
	return n, nil
}

// ReadFrame refuses a declared length over the limit after the 4-byte prefix,
// before it allocates or reads a body: a peer cannot make Go reserve 4 GiB.
func TestReadFrameRefusesOversizeBeforeReading(t *testing.T) {
	prefix := make([]byte, 4)
	binary.BigEndian.PutUint32(prefix, approver.MaxFrame+1)
	reader := &countingReader{data: append(prefix, bytes.Repeat([]byte{'x'}, 1024)...)}
	_, err := approver.ReadFrame(reader)
	e := wantCode(t, err, tkerr.Internal)
	if !strings.Contains(e.Hint, "protocol") {
		t.Errorf("hint %q does not name the helper protocol", e.Hint)
	}
	if reader.n > 4 {
		t.Errorf("ReadFrame read %d bytes, want at most the 4-byte prefix", reader.n)
	}
}

// ReadFrame accepts exactly MaxFrame of payload and refuses MaxFrame+1: the
// prefix is the payload count, the boundary is >, not >=, and the size error
// names the announced count so it cannot be mistaken for a short read.
func TestReadFrameBoundary(t *testing.T) {
	const wrapper = 26 // {"body":"…","kind":"hello"}
	body := strings.Repeat("a", approver.MaxFrame-wrapper)
	frame, err := approver.Encode(approver.Frame{Kind: approver.KindHello, Body: json.RawMessage(`"` + body + `"`)})
	if err != nil {
		t.Fatalf("Encode of exactly MaxFrame = %v, want a frame", err)
	}
	got, err := approver.ReadFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("ReadFrame of exactly MaxFrame = %v, want a frame", err)
	}
	if got.Kind != approver.KindHello {
		t.Fatalf("ReadFrame kind = %q, want %q", got.Kind, approver.KindHello)
	}
	if want := `"` + body + `"`; string(got.Body) != want {
		t.Fatalf("ReadFrame body is not the exactly-MaxFrame payload")
	}

	over := make([]byte, 4)
	binary.BigEndian.PutUint32(over, approver.MaxFrame+1)
	_, err = approver.ReadFrame(bytes.NewReader(over))
	e := wantCode(t, err, tkerr.Internal)
	if !strings.Contains(e.Message, "65537") {
		t.Errorf("message %q does not name the announced %d bytes", e.Message, approver.MaxFrame+1)
	}
}

// ReadFrame checks the announced length before it reads a body: a peer that
// announces a huge frame and sends nothing gets the size error, not EOF, and
// the error names the announced count.
func TestReadFrameHugeLengthIsSizeErrorNotEOF(t *testing.T) {
	prefix := make([]byte, 4)
	binary.BigEndian.PutUint32(prefix, ^uint32(0))
	_, err := approver.ReadFrame(bytes.NewReader(prefix))
	e := wantCode(t, err, tkerr.Internal)
	if !strings.Contains(e.Message, "4294967295") {
		t.Errorf("message %q does not name the announced 4294967295 bytes", e.Message)
	}
	if strings.Contains(e.Message, "ended before its body") {
		t.Errorf("message %q is the EOF error, so the body was read first", e.Message)
	}
}

// Exactly MaxFrame of payload is one frame; one more byte is over the limit, and
// the refusal is the wire's internal_error rather than a plan error.
func TestExactlyMaxFrameAcceptedAndOneMoreRefused(t *testing.T) {
	const wrapper = 26 // {"body":"…","kind":"hello"}
	body := strings.Repeat("a", approver.MaxFrame-wrapper)
	frame, err := approver.Encode(approver.Frame{Kind: approver.KindHello, Body: json.RawMessage(`"` + body + `"`)})
	if err != nil {
		t.Fatalf("Encode of exactly MaxFrame = %v, want a frame", err)
	}
	if len(frame) != 4+approver.MaxFrame {
		t.Fatalf("frame length = %d, want %d", len(frame), 4+approver.MaxFrame)
	}
	if _, err := approver.Decode(frame); err != nil {
		t.Fatalf("Decode of exactly MaxFrame = %v", err)
	}
	over := approver.Frame{Kind: approver.KindHello, Body: json.RawMessage(`"` + body + `a"`)}
	_, err = approver.Encode(over)
	e := wantCode(t, err, tkerr.Internal)
	if !strings.Contains(e.Hint, "protocol") {
		t.Errorf("hint %q does not name the helper protocol", e.Hint)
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
