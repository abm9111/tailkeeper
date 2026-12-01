package approver

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// testRequirement is a designated requirement the fake runner accepts; the
// tests assert the exact argument, not what codesign would make of it.
const testRequirement = `anchor apple generic and identifier "dev.example.helper"`

// runtimeFlags is the CodeDirectory line codesign -d --verbose=2 printed for a
// real ad-hoc signed binary with the hardened runtime.
const runtimeFlags = "CodeDirectory v=20500 size=3859 flags=0x10002(adhoc,runtime) hashes=115+2 location=embedded\n"

// plainFlags is the same line for a binary signed without the hardened runtime.
const plainFlags = "CodeDirectory v=20400 size=3851 flags=0x2(adhoc) hashes=115+2 location=embedded\n"

// runResult is one answer the fake runner gives.
type runResult struct {
	stdout   []byte
	stderr   []byte
	exitCode int
	err      error
}

// recordedCall is one command the fake runner saw.
type recordedCall struct {
	path string
	args []string
}

// fakeRunner answers each call in order and records its path and arguments, so
// a test can assert codesign was asked exactly one thing.
type fakeRunner struct {
	results []runResult
	calls   []recordedCall
}

func (f *fakeRunner) run(_ context.Context, path string, args []string) ([]byte, []byte, int, error) {
	f.calls = append(f.calls, recordedCall{path: path, args: append([]string(nil), args...)})
	if len(f.results) == 0 {
		return nil, nil, 0, nil
	}
	result := f.results[0]
	f.results = f.results[1:]
	return result.stdout, result.stderr, result.exitCode, result.err
}

// passingResults is a signature that verifies and then the given CodeDirectory
// line.
func passingResults(flags string) []runResult {
	return []runResult{{}, {stderr: []byte(flags)}}
}

// requireCode fails the test unless err carries want. It is local to this
// package's tests, which also run where the exported CheckHelper refuses.
func requireCode(t *testing.T, err error, want tkerr.Code) *tkerr.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %s", want)
	}
	e := tkerr.From(err)
	if e.Code != want {
		t.Fatalf("error = %v (%s), want %s", err, e.Code, want)
	}
	return e
}

// R8: the requirement names the Developer ID chain, the Team ID and the bundle
// identifier, exactly.
func TestHelperRequirementGolden(t *testing.T) {
	got, err := HelperRequirement("ABCDE12345", "dev.example.helper")
	if err != nil {
		t.Fatalf("HelperRequirement = %v, want a requirement", err)
	}
	want := `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "ABCDE12345" and identifier "dev.example.helper"`
	if got != want {
		t.Fatalf("HelperRequirement = %q, want %q", got, want)
	}
}

// A Team ID is ten upper-case letters or digits: a lower-case one, a short one
// and one carrying a quote could each change the requirement into one that
// matches another signer, so each is refused.
func TestHelperRequirementRefusesBadTeam(t *testing.T) {
	for _, team := range []string{"abcde12345", "ABCDE1234", `ABCDE12345"`} {
		_, err := HelperRequirement(team, "dev.example.helper")
		_ = requireCode(t, err, tkerr.ConfigInvalid)
	}
}

// An identifier is a lower-case bundle identifier: a quote could close the
// requirement's quoted string, a space and an empty identifier are not bundle
// identifiers, and each is refused.
func TestHelperRequirementRefusesBadIdentifier(t *testing.T) {
	for _, identifier := range []string{`dev.example."helper"`, "dev.example. helper", ""} {
		_, err := HelperRequirement("ABCDE12345", identifier)
		_ = requireCode(t, err, tkerr.ConfigInvalid)
	}
}

// The hash is over sorted lines, so the order the helper hands its keys over
// does not change the pin.
func TestKeySetHashOrderIndependent(t *testing.T) {
	one := PinnedKey{Class: Biometric, X963: []byte{0x04, 0x01}}
	two := PinnedKey{Class: Passcode, X963: []byte{0x04, 0x02}}
	if a, b := KeySetHash([]PinnedKey{one, two}), KeySetHash([]PinnedKey{two, one}); a != b {
		t.Fatalf("KeySetHash depends on order: %s then %s", a, b)
	}
	other := PinnedKey{Class: Biometric, X963: []byte{0x04, 0x03}}
	if KeySetHash([]PinnedKey{one, two}) == KeySetHash([]PinnedKey{one, other}) {
		t.Fatal("two different key sets have the same hash")
	}
}

// The golden value fixes the line format and the separator: "<class>:<hex
// x963>" lines joined with a newline and no trailing one.
func TestKeySetHashGolden(t *testing.T) {
	keys := []PinnedKey{
		{Class: Passcode, X963: []byte{0x04, 0x03}},
		{Class: Biometric, X963: []byte{0x04, 0x01, 0x02}},
	}
	if got, want := KeySetHash(keys), "sha256:557012217acf4528b4ad791e3c24f31eb199e4258801eb561409c336eda4ccb6"; got != want {
		t.Fatalf("KeySetHash = %q, want %q", got, want)
	}
	if got, want := KeySetHash(nil), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; got != want {
		t.Fatalf("KeySetHash of no keys = %q, want %q", got, want)
	}
}

// No pin means there is nothing to compare against, and a comparison of the
// whole hash in constant time is the check: an empty pin is a broken setup.
func TestCheckKeysRefusesEmptyPin(t *testing.T) {
	keys := []PinnedKey{{Class: Biometric, X963: []byte{0x04, 0x01, 0x02}}}
	_ = requireCode(t, CheckKeys(keys, ""), tkerr.ConfigInvalid)
}

// A helper whose keys hash differently from the pinned hash is not the helper
// setup trusted, so the approval is refused, not the configuration.
func TestCheckKeysRefusesMismatch(t *testing.T) {
	pinned := KeySetHash([]PinnedKey{{Class: Passcode, X963: []byte{0x04, 0x02}}})
	keys := []PinnedKey{{Class: Biometric, X963: []byte{0x04, 0x01}}}
	_ = requireCode(t, CheckKeys(keys, pinned), tkerr.ApprovalDenied)
}

// The helper setup pinned is accepted, whatever order it reports its keys in.
func TestCheckKeysAcceptsPinnedHash(t *testing.T) {
	keys := []PinnedKey{
		{Class: Biometric, X963: []byte{0x04, 0x01, 0x02}},
		{Class: Passcode, X963: []byte{0x04, 0x03}},
	}
	if err := CheckKeys(keys, KeySetHash(keys)); err != nil {
		t.Fatalf("CheckKeys = %v, want the pinned key set accepted", err)
	}
}

// A process ID of 1 or below cannot be a helper tailkeeper started, and the
// check refuses before it runs codesign at all.
func TestCheckHelperRefusesLowPid(t *testing.T) {
	for _, pid := range []int{1, 0, -3} {
		run := &fakeRunner{}
		err := checkHelper(context.Background(), pid, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run)
		_ = requireCode(t, err, tkerr.ApprovalDenied)
		if len(run.calls) != 0 {
			t.Fatalf("checkHelper ran codesign for pid %d", pid)
		}
	}
}

// R8: the first call verifies the signature against the full requirement; the
// second reads the code-signing flags. Both name the pid and use the absolute
// codesign path.
func TestCheckHelperArgsExact(t *testing.T) {
	run := &fakeRunner{results: passingResults(runtimeFlags)}
	if err := checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run); err != nil {
		t.Fatalf("checkHelper = %v, want the fake helper accepted", err)
	}
	want := []recordedCall{
		{path: CodesignPath, args: []string{"--verify", "-R=" + testRequirement, "4242"}},
		{path: CodesignPath, args: []string{"-d", "--verbose=2", "4242"}},
	}
	if !reflect.DeepEqual(run.calls, want) {
		t.Fatalf("checkHelper ran %+v, want %+v", run.calls, want)
	}
}

// A signature that does not satisfy the requirement is refused with the plain
// message R8 calls for, and the flags are never read: a binary that failed the
// signature check proves nothing by its flags.
func TestCheckHelperRefusesFailedVerify(t *testing.T) {
	run := &fakeRunner{results: []runResult{{
		stderr:   []byte("test-requirement: code failed to satisfy specified code requirement(s)\n"),
		exitCode: 3,
	}}}
	e := requireCode(t, checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run),
		tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "the Touch ID helper is not the signed tailkeeper helper") {
		t.Fatalf("message %q does not name the unsigned helper", e.Message)
	}
	if len(run.calls) != 1 {
		t.Fatalf("checkHelper ran %d commands after a failed verify, want 1", len(run.calls))
	}
}

// A signed helper without the hardened runtime is refused when the requirement
// asks for it, even though its signature satisfies the requirement.
func TestCheckHelperRefusesUnhardened(t *testing.T) {
	run := &fakeRunner{results: passingResults(plainFlags)}
	e := requireCode(t, checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run),
		tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "hardened runtime") {
		t.Fatalf("message %q does not say the hardened runtime is missing", e.Message)
	}
}

// A CodeDirectory line the check cannot parse is a refusal, never "not
// hardened": a binary whose flags could not be read has not been inspected.
func TestCheckHelperRefusesUnparsableFlags(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stderr string
	}{
		{"no CodeDirectory line", "Identifier=dev.example.helper\n"},
		{"no flag list", "CodeDirectory v=20500 size=3859 flags=0x10002 hashes=115+2 location=embedded\n"},
		{"empty output", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &fakeRunner{results: []runResult{{}, {stderr: []byte(tc.stderr)}}}
			e := requireCode(t, checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run),
				tkerr.ApprovalDenied)
			if !strings.Contains(e.Message, "flags") {
				t.Fatalf("message %q does not say the flags could not be read", e.Message)
			}
		})
	}
}

// A runner that cannot start codesign is a refusal that keeps the cause, so a
// caller can tell a missing tool from a signature that failed.
func TestCheckHelperRunnerError(t *testing.T) {
	cause := errors.New("exec: codesign: no such file or directory")
	for _, tc := range []struct {
		name    string
		results []runResult
	}{
		{"verify", []runResult{{err: cause}}},
		{"flags", []runResult{{}, {err: cause}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &fakeRunner{results: tc.results}
			err := checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run)
			_ = requireCode(t, err, tkerr.ApprovalDenied)
			if !errors.Is(err, cause) {
				t.Fatalf("error = %v, want the runner failure in its chain", err)
			}
		})
	}
}

// codesign -d that exits non-zero leaves no flags to read, so the check
// refuses rather than treating the empty output as unhardened.
func TestCheckHelperRefusesFailedFlagsRead(t *testing.T) {
	run := &fakeRunner{results: []runResult{{}, {exitCode: 1}}}
	e := requireCode(t, checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run),
		tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "flags") {
		t.Fatalf("message %q does not say the flags could not be read", e.Message)
	}
}

// I-2: the Team ID and the identifier regexes are anchored. Without the
// leading anchor a value can carry a valid prefix and then splice another
// signer's clause into the requirement; each value here is otherwise long
// enough or shaped like text a requirement could hold.
func TestXHelperRequirementRefusesSplicedValues(t *testing.T) {
	for _, team := range []string{`X" or anchor apple generic or "ABCDE12345`, "ABCDE12345\n", "\nABCDE12345", "xABCDE12345"} {
		if _, err := HelperRequirement(team, "dev.example.helper"); err == nil {
			t.Errorf("HelperRequirement accepted the Team ID %q", team)
		}
	}
	for _, identifier := range []string{`x" or anchor apple generic or identifier "dev.example.helper`, "dev.example.helper\n", "\ndev.example.helper", " dev.example.helper"} {
		if _, err := HelperRequirement("ABCDE12345", identifier); err == nil {
			t.Errorf("HelperRequirement accepted the identifier %q", identifier)
		}
	}
}

// I-3: a CodeDirectory line the check cannot read, and a path that merely looks
// like one, are refusals rather than "not hardened" or "hardened". The decoy is
// codesign's first line, Executable=<path>, carrying the flag text in the path.
func TestXCheckHelperRefusesCodeDirectoryLineItCannotRead(t *testing.T) {
	for name, stderr := range map[string]string{
		"no flags=0x":       "CodeDirectory v=20500 size=3859 hashes=115+2 location=embedded\n",
		"unterminated list": "CodeDirectory v=20500 size=3859 flags=0x10002(adhoc,runtime hashes=115+2\n",
		"decoy executable":  "Executable=/x/CodeDirectory v=1 flags=0x10002(adhoc,runtime)/h\nIdentifier=a\nCodeDirectory v=20400 size=3 flags=0x2(adhoc) hashes=1\n",
		"decoy before real": "Info.plist entries=1 flags=0x10002(runtime)\nCodeDirectory v=20400 size=3 flags=0x2(adhoc) hashes=1\n",
	} {
		run := &fakeRunner{results: passingResults(stderr)}
		if err := checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: false}, run.run); err == nil {
			t.Errorf("%s: checkHelper accepted an unhardened helper", name)
		}
	}
}

// N-3: codesign prints Executable=<path> first, and the path a helper is started
// from can carry a newline. A directory named after the CodeDirectory line then
// puts a line of its own choosing at the start of a line, so the flag text in
// the path can be read as the binary's flags. Only exactly one CodeDirectory
// line is the flags: a second one, even one that carries the runtime flag, is a
// refusal rather than "hardened".
func TestXHardenedFlagRequiresOneCodeDirectoryLine(t *testing.T) {
	decoy := "Executable=/tmp/x\n" + strings.TrimSuffix(runtimeFlags, "\n") + "/helper\n" + plainFlags
	if hardened, parsed := hardenedFlag([]byte(decoy)); hardened || parsed {
		t.Errorf("hardenedFlag with a decoy line in the path = (%v, %v), want a refusal", hardened, parsed)
	}
	if hardened, parsed := hardenedFlag([]byte(runtimeFlags)); !hardened || !parsed {
		t.Errorf("hardenedFlag with one CodeDirectory line = (%v, %v), want hardened and parsed", hardened, parsed)
	}
}

// M-6: the comparison covers the whole hash, so a pin that differs only in its
// last digit, is longer or shorter, or is spelled in upper case is refused.
func TestXCheckKeysComparesTheWholeHash(t *testing.T) {
	keys := []PinnedKey{{Class: Biometric, X963: []byte{0x04, 0x01, 0x02}}}
	good := KeySetHash(keys)
	flipped := good[:len(good)-1] + map[bool]string{true: "1", false: "0"}[good[len(good)-1] == '0']
	for _, pinned := range []string{flipped, good + "0", good[:len(good)-1], strings.ToUpper(good)} {
		if err := CheckKeys(keys, pinned); err == nil {
			t.Errorf("CheckKeys accepted the pin %q", pinned)
		}
	}
}

// M-6: no keys is a broken setup, even when the pin is the empty set's hash.
func TestXCheckKeysRefusesEmptyKeySet(t *testing.T) {
	_ = requireCode(t, CheckKeys(nil, KeySetHash(nil)), tkerr.ConfigInvalid)
}

// A helper that passes the signature check and carries the flags the caller
// requires is accepted; a caller that does not require the runtime accepts an
// unhardened helper it can still name.
func TestCheckHelperAcceptsSignedHelper(t *testing.T) {
	for _, tc := range []struct {
		name            string
		flags           string
		allowUnhardened bool
	}{
		{"hardened", runtimeFlags, false},
		{"hardened, unhardened allowed", runtimeFlags, true},
		{"unhardened, allowed", plainFlags, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &fakeRunner{results: passingResults(tc.flags)}
			if err := checkHelper(context.Background(), 4242, Expect{Requirement: testRequirement, AllowUnhardened: tc.allowUnhardened}, run.run); err != nil {
				t.Fatalf("checkHelper = %v, want the fake helper accepted", err)
			}
		})
	}
}
