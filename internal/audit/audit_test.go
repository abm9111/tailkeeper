package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

func fixedNow() time.Time { return time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC) }

// testLockWait replaces the 2 s production lock wait in tests whose writers wait
// on each other or on the test itself for as long as it takes: on a loaded runner
// a correct log can stay locked past 2 s. The tests of the wait set their own.
const testLockWait = 30 * time.Second

func openLog(t *testing.T) *Log {
	t.Helper()
	l, err := Open(filepath.Join(t.TempDir(), "logs", FileName), fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAppendChainsAndVerifies(t *testing.T) {
	l := openLog(t)
	for i := 0; i < 5; i++ {
		if err := l.Append("read", map[string]any{"tool": "devices_list", "bytes": i}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := Verify(l.Path())
	if err != nil || n != 5 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	entries, err := Tail(l.Path(), 2)
	if err != nil || len(entries) != 2 || entries[1]["seq"].(float64) != 5 {
		t.Fatalf("Tail = %v, %v", entries, err)
	}
	if runtime.GOOS != "windows" { // Windows reports no POSIX modes
		fi, _ := os.Stat(l.Path())
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("log mode = %04o, want 0600", fi.Mode().Perm())
		}
		di, _ := os.Stat(filepath.Dir(l.Path()))
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %04o, want 0700", di.Mode().Perm())
		}
	}
}

// Append writes through the handle it closes, so a Close that fails is returned. A
// stand-in unlock closes the handle early, which makes the deferred Close fail; the
// entry itself was written and synced, and the chain still verifies.
func TestAppendReturnsACloseError(t *testing.T) {
	l := openLog(t)
	prev := unlockFile
	t.Cleanup(func() { unlockFile = prev })
	unlockFile = func(f *os.File) error { _ = prev(f); return f.Close() }
	err := l.Append("read", map[string]any{"tool": "devices_list"})
	unlockFile = prev
	if e := tkerr.From(err); err == nil || e.Code != tkerr.AuditUnavailable || !strings.Contains(e.Message, "closing") {
		t.Fatalf("Append with a failing Close = %v, want audit_unavailable naming the close", err)
	}
	// The CLI puts "this read was not audited:" before this message, so it must say the
	// entry is in the log and why the append is still reported as failed.
	if m := tkerr.From(err).Message; !strings.Contains(m, "is in the log") || !strings.Contains(m, "reported as failed") {
		t.Errorf("the message %q does not reconcile \"written\" with a failed append", m)
	}
	if n, err := Verify(l.Path()); err != nil || n != 1 {
		t.Errorf("Verify = %d, %v; want the one entry that was written", n, err)
	}
	if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
		t.Errorf("the next Append: %v", err)
	}
}

// A Close that fails is returned unless an earlier error is: the entry that was not
// written is the news, and the Close of a handle that failed says less. The tests close
// the handle early, as above, so that the deferred Close fails too: once after the line
// could not be encoded, once after lastLine refused the log. (Closing the handle in the
// lock instead would fail in openLocked, which never hands Append a handle, and so
// reach neither the code under test nor its deferred Close.)
func TestAppendReturnsTheEncodingErrorWhenCloseFailsToo(t *testing.T) {
	prevUnlock := unlockFile
	t.Cleanup(func() { unlockFile = prevUnlock })
	closeEarly := func(f *os.File) error { _ = prevUnlock(f); return f.Close() }

	// The entry cannot be encoded (a channel is no JSON), and the Close fails.
	l := openLog(t)
	unlockFile = closeEarly
	err := l.Append("read", map[string]any{"tool": make(chan int)})
	unlockFile = prevUnlock
	if err == nil || strings.Contains(err.Error(), "closing") || strings.Contains(err.Error(), "already closed") {
		t.Fatalf("Append of an entry that cannot be encoded, with a failing Close = %v, want the encoding error", err)
	}
	if n, verr := Verify(l.Path()); verr != nil || n != 0 {
		t.Errorf("Verify = %d, %v; want an empty, intact log", n, verr)
	}
	if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
		t.Errorf("the next Append: %v", err)
	}

}

// The log does not end with a newline, so lastLine refuses it, and the Close fails.
func TestAppendReturnsTheLogErrorWhenCloseFailsToo(t *testing.T) {
	prevUnlock := unlockFile
	t.Cleanup(func() { unlockFile = prevUnlock })
	closeEarly := func(f *os.File) error { _ = prevUnlock(f); return f.Close() }

	l := openLog(t)
	if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(l.Path(), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"half a line`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	unlockFile = closeEarly
	err = l.Append("read", map[string]any{"tool": "devices_list"})
	unlockFile = prevUnlock
	if e := tkerr.From(err); err == nil || e.Code != tkerr.AuditUnavailable || !strings.Contains(e.Message, "does not end with a newline") ||
		strings.Contains(e.Message, "closing") {
		t.Fatalf("Append to a log without a final newline, with a failing Close = %v, want audit_unavailable for the log, not the close", err)
	}
	if after, rerr := os.ReadFile(l.Path()); rerr != nil || !bytes.Equal(after, before) {
		t.Errorf("the log changed: %q, %v", after, rerr)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	cases := map[string]struct {
		mutate func([][]byte) [][]byte
		line   string // the first broken line
		why    string // what Verify says is wrong with it
	}{
		"modified": {func(lines [][]byte) [][]byte {
			lines[1] = bytes.Replace(lines[1], []byte("devices_list"), []byte("devices_lisT"), 1)
			return lines
		}, "line 2", "hash does not match its content"},
		"removed":  {func(lines [][]byte) [][]byte { return append(lines[:1], lines[2:]...) }, "line 2", "has seq 3, want 2"},
		"inserted": {func(lines [][]byte) [][]byte { return append(lines[:2], append([][]byte{lines[0]}, lines[2:]...)...) }, "line 3", "has seq 1, want 3"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l := openLog(t)
			for i := 0; i < 4; i++ {
				if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
					t.Fatal(err)
				}
			}
			data, _ := os.ReadFile(l.Path())
			lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
			lines = c.mutate(lines)
			if err := os.WriteFile(l.Path(), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Verify(l.Path())
			if e, ok := tkerr.As(err); !ok || e.Code != tkerr.AuditUnavailable || !strings.Contains(e.Message, c.line+" "+c.why) {
				t.Errorf("Verify err = %v, want a break at %s: %s", err, c.line, c.why)
			}
		})
	}
}

// Every reserved name is refused, each with the internal code and a message that
// names it: a name dropped from the set would let a caller overwrite the chain.
func TestReservedFieldsRefused(t *testing.T) {
	for _, name := range []string{"v", "seq", "ts", "prev", "event", "hash"} {
		t.Run(name, func(t *testing.T) {
			l := openLog(t)
			err := l.Append("read", map[string]any{name: 99})
			e, ok := tkerr.As(err)
			if !ok || e.Code != tkerr.Internal || !strings.Contains(e.Message, "audit field name "+name+" is reserved") {
				t.Fatalf("Append with the reserved field %q = %v, want internal: audit field name %s is reserved", name, err, name)
			}
			if data, rerr := os.ReadFile(l.Path()); rerr != nil || len(data) != 0 {
				t.Errorf("the log holds %q, %v after a refused field; want it empty", data, rerr)
			}
		})
	}
}

func TestConcurrentAppendsKeepChain(t *testing.T) {
	l := openLog(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l2, err := Open(l.Path(), fixedNow)
			if err != nil {
				t.Error(err)
				return
			}
			l2.SetLockWait(testLockWait)
			if err := l2.Append("read", map[string]any{"tool": "x"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n, err := Verify(l.Path()); err != nil || n != 20 {
		t.Fatalf("Verify after concurrent appends = %d, %v", n, err)
	}
}

func TestAppendRefusesCorruptTail(t *testing.T) {
	l := openLog(t)
	corrupt := []byte("not json\n")
	if err := os.WriteFile(l.Path(), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	err := l.Append("read", nil)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.AuditUnavailable || !strings.Contains(e.Message, "the last audit line is unreadable") {
		t.Fatalf("Append chained onto a corrupt line = %v, want audit_unavailable: the last audit line is unreadable", err)
	}
	if after, rerr := os.ReadFile(l.Path()); rerr != nil || !bytes.Equal(after, corrupt) {
		t.Errorf("Append changed a log it refused: %q, %v", after, rerr)
	}
}

func TestAppendRefusesCredentialShapes(t *testing.T) {
	l := openLog(t)
	shape := "tskey" + "-api-" + strings.Repeat("C", 12) // assembled so no literal matches a scanner rule
	err := l.Append("read", map[string]any{"tool": "devices_list", "note": shape})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.OutputWithheld {
		t.Fatalf("err = %v, want output_withheld", err)
	}
	data, _ := os.ReadFile(l.Path())
	if strings.Contains(string(data), "CCCC") {
		t.Fatal("a credential-shaped value reached the audit file")
	}
}

func TestTailShowsDamagedLines(t *testing.T) {
	l := openLog(t)
	for i := 0; i < 3; i++ {
		if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(l.Path(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("garbage\n")
	_ = f.Close()
	got, err := Tail(l.Path(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1]["unreadable"] == nil || got[1]["line"] != 4 {
		t.Fatalf("tail = %v", got)
	}
}

// A line over the 4 MiB read buffer is named by its number, as Verify names it, and the
// entries read before it are still returned; it was "cannot read <path>" with no line,
// and the caller dropped what had been read.
func TestTailNamesALongLineAndKeepsWhatItRead(t *testing.T) {
	l := openLog(t)
	for i := 0; i < 3; i++ {
		if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(l.Path(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(strings.Repeat("x", 4<<20+1) + "\n")
	_ = f.Close()
	got, err := Tail(l.Path(), 2)
	e := tkerr.From(err)
	if e == nil || e.Code != tkerr.AuditUnavailable || !strings.Contains(e.Message, "line 4 is longer than 4 MiB") || e.Hint == "" {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 2 || got[1]["tool"] != "devices_list" {
		t.Fatalf("entries read before the long line = %v", got)
	}
}

func TestVerifyRejectsDataAfterAnEntry(t *testing.T) {
	l := openLog(t)
	if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(l.Path())
	forged := append(bytes.TrimRight(data, "\n"), []byte(`{"event":"forged"}`+"\n")...)
	if err := os.WriteFile(l.Path(), forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(l.Path()); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("Verify = %v, want line 1 broken", err)
	}
}

// Verify reads a line through a 4 MiB buffer and refuses a longer one by name, at the
// line's own number, instead of reporting it as not JSON or running out of memory.
// Append never writes more than MaxLine, so only an edited log holds such a line.
func TestVerifyRefusesALineOverFourMiB(t *testing.T) {
	for _, valid := range []int{0, 2} {
		t.Run(fmt.Sprintf("after %d valid lines", valid), func(t *testing.T) {
			l := openLog(t)
			for i := 0; i < valid; i++ {
				if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
					t.Fatal(err)
				}
			}
			f, err := os.OpenFile(l.Path(), os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(strings.Repeat("x", 5<<20) + "\n"); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			n, err := Verify(l.Path())
			want := fmt.Sprintf("audit log line %d is longer than 4 MiB", valid+1)
			if e, ok := tkerr.As(err); !ok || e.Code != tkerr.AuditUnavailable || !strings.Contains(e.Message, want) {
				t.Fatalf("Verify = %d, %v; want audit_unavailable: %s", n, err, want)
			}
			if n != valid {
				t.Errorf("Verify counted %d valid lines, want the %d before the long one", n, valid)
			}
		})
	}
}

func TestAppendRefusesALogWithoutAFinalNewline(t *testing.T) {
	l := openLog(t)
	if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(l.Path())
	cut := bytes.TrimRight(data, "\n")
	if err := os.WriteFile(l.Path(), cut, 0o600); err != nil {
		t.Fatal(err)
	}
	err := l.Append("read", map[string]any{"tool": "dns_get"})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.AuditUnavailable {
		t.Fatalf("err = %v, want audit_unavailable", err)
	}
	if after, _ := os.ReadFile(l.Path()); !bytes.Equal(after, cut) {
		t.Fatal("Append changed a log it refused")
	}
}

func TestAppendRefusesOversizedLines(t *testing.T) {
	l := openLog(t)
	if err := l.Append("read", map[string]any{"note": strings.Repeat("x", MaxLine)}); err == nil {
		t.Fatal("an oversized line was written")
	}
	if err := l.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
		t.Fatalf("the log is unusable after a refused line: %v", err)
	}
	if n, err := Verify(l.Path()); err != nil || n != 1 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
}

func TestStructValuedFieldsVerify(t *testing.T) {
	l := openLog(t)
	type requester struct {
		Zed string `json:"zed"`
		Abc string `json:"abc"`
	}
	if err := l.Append("read", map[string]any{"requester": requester{Zed: "z", Abc: "a"}, "n": int64(9007199254740993)}); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(l.Path()); err != nil || n != 1 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
}

func TestOpenTightensExistingModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports no POSIX modes: os.Chmod only sets the read-only attribute there")
	}
	dir := filepath.Join(t.TempDir(), "logs")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, fixedNow); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", p, got, want)
		}
	}
}

func TestVerifyDetectsARewrittenChainLink(t *testing.T) {
	l := openLog(t)
	for i := 0; i < 2; i++ {
		if err := l.Append("read", map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(l.Path())
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	dec := json.NewDecoder(bytes.NewReader(lines[1]))
	dec.UseNumber()
	var entry map[string]any
	if err := dec.Decode(&entry); err != nil {
		t.Fatal(err)
	}
	// A forger who recomputes the line's own hash still breaks the link to line 1.
	entry["prev"] = "sha256:" + strings.Repeat("0", 64)
	sum, err := hashOf(entry)
	if err != nil {
		t.Fatal(err)
	}
	entry["hash"] = sum
	lines[1], _ = json.Marshal(entry)
	if err := os.WriteFile(l.Path(), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(l.Path()); err == nil || !strings.Contains(err.Error(), "does not chain") {
		t.Fatalf("Verify = %v, want a broken chain at line 2", err)
	}
}

func TestAppendWaitsTwoSecondsUnlessTold(t *testing.T) {
	// The changelog states this wait.
	l, err := Open(filepath.Join(t.TempDir(), FileName), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		set, want time.Duration
	}{{0, 2 * time.Second}, {5 * time.Millisecond, 5 * time.Millisecond}, {0, 2 * time.Second}} {
		l.SetLockWait(c.set)
		if got := l.wait(); got != c.want {
			t.Errorf("after SetLockWait(%s): wait = %s, want %s", c.set, got, c.want)
		}
	}
}

// AppendRecord says where the line went, so a later reader can find it again: the
// child's marker names the parent's write_intent line this way (design §14).
func TestAppendRecordReturnsTheLinePositionAndFindLocatesIt(t *testing.T) {
	l := openLog(t)
	seq, hash, err := l.AppendRecord("write_intent", map[string]any{"plan": "0123456789ab", "digest": "sha256:x"})
	if err != nil {
		t.Fatal(err)
	}
	if seq != 1 || !strings.HasPrefix(hash, "sha256:") {
		t.Fatalf("AppendRecord = seq %d, hash %q, want seq 1 and a sha256 hash", seq, hash)
	}
	entry, found, err := Find(l.Path(), seq, hash)
	if err != nil || !found {
		t.Fatalf("Find = %v, %v, want the line", found, err)
	}
	if entry["event"] != "write_intent" || entry["plan"] != "0123456789ab" {
		t.Errorf("Find returned %v, want the intent line", entry)
	}
	if _, found, err := Find(l.Path(), seq, "sha256:"+strings.Repeat("0", 64)); err != nil || found {
		t.Errorf("Find with a hash the line does not have = %v, %v, want not found", found, err)
	}
	if _, found, err := Find(l.Path(), seq+1, hash); err != nil || found {
		t.Errorf("Find at a sequence number that does not exist = %v, %v, want not found", found, err)
	}
	if _, found, err := Find(filepath.Join(t.TempDir(), "absent", FileName), seq, hash); err != nil || found {
		t.Errorf("Find in a missing log = %v, %v, want not found and no error", found, err)
	}
}

// A line whose content was changed without rehashing it is not the line the marker
// names: Find refuses the log rather than trust a forged position.
func TestFindRefusesAModifiedLine(t *testing.T) {
	l := openLog(t)
	seq, hash, err := l.AppendRecord("write_intent", map[string]any{"plan": "0123456789ab"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	forged := bytes.Replace(data, []byte("0123456789ab"), []byte("0123456789ac"), 1)
	if err := os.WriteFile(l.Path(), forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := Find(l.Path(), seq, hash); err == nil || found {
		t.Fatalf("Find on a modified line = %v, %v, want an error and no line", found, err)
	}
}
