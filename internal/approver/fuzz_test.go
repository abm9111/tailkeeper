package approver_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approver"
)

// FuzzDecode holds the codec to one property: a frame Decode accepts is exactly
// the frame Encode writes. The seeds are the committed corpus frames plus a
// frame that is valid JSON but not canonical, so a codec that accepts it fails
// here even before a fuzzer finds anything.
func FuzzDecode(f *testing.F) {
	dir := filepath.Join("testdata", "conformance", "frames")
	entries, err := os.ReadDir(dir)
	if err != nil {
		f.Fatalf("read the corpus frames: %v", err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			f.Fatalf("read %s: %v", entry.Name(), err)
		}
		f.Add(data)
	}
	nonCanonical := []byte(`{"body":{},"kind": "hello"}`)
	prefixed := make([]byte, 4+len(nonCanonical))
	binary.BigEndian.PutUint32(prefixed[:4], uint32(len(nonCanonical)))
	copy(prefixed[4:], nonCanonical)
	f.Add(prefixed)
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := approver.Decode(data)
		if err != nil {
			return
		}
		encoded, err := approver.Encode(frame)
		if err != nil {
			t.Fatalf("Encode(Decode(%x)) = %v, want a frame", data, err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatalf("Encode(Decode(%x)) = %x, want the input bytes", data, encoded)
		}
	})
}
