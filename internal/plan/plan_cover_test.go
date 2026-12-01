//go:build !windows

package plan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/safefile"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// invalidUTF8JSON is a value whose MarshalJSON emits a string holding a byte that
// is not UTF-8: encoding/json copies the raw bytes, so Canonical must catch them
// rather than publish them.
type invalidUTF8JSON struct{}

func (invalidUTF8JSON) MarshalJSON() ([]byte, error) { return []byte{'"', 0xff, '"'}, nil }

// skipAsRoot skips a test whose point is a permission refusal the root user does
// not meet.
func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads and writes a directory whose mode denies others")
	}
}

// decodeFirst runs the canonical decoder over raw, so a test can feed it JSON that
// Canonical itself never produces.
func decodeFirst(raw string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	return decodeCanonical(dec)
}

// Canonical encodes the JSON values a plan can hold, and refuses a value it cannot
// encode at all or one carrying text that is not UTF-8, byte slices, arrays and
// nil included.

// coverPackage is the go list pattern this file's tests hold at COVER_PKG_MIN.
const coverPackage = "./internal/plan"

// requireCoverPkgGate fails the test unless `make cover-pkg` runs this package's
// own tests at COVER_PKG_MIN: these tests enforce that gate, so a pass outside it
// would enforce nothing. It is the first line of every new test in this file.
func requireCoverPkgGate(t *testing.T) {
	t.Helper()
	mk, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatalf("cannot read the Makefile: %v", err)
	}
	names, minimum := false, false
	for _, line := range strings.Split(string(mk), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 3 && fields[0] == "COVER_PKGS" && fields[1] == "?=":
			for _, name := range fields[2:] {
				if name == coverPackage {
					names = true
				}
			}
		case len(fields) == 3 && fields[0] == "COVER_PKG_MIN" && fields[1] == "?=" && fields[2] == "95":
			minimum = true
		}
	}
	if !names || !minimum {
		t.Fatalf("`make cover-pkg` does not gate %s at COVER_PKG_MIN 95", coverPackage)
	}
}

func TestCanonicalHandlesNilsArraysBytesAndBadValues(t *testing.T) {
	requireCoverPkgGate(t)
	got, err := Canonical(map[string]any{"b": []byte("ab"), "a": [2]string{"x", "y"}, "n": nil})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":["x","y"],"b":"YWI=","n":null}`; string(got) != want {
		t.Errorf("Canonical = %s, want %s", got, want)
	}
	for name, in := range map[string]any{
		"unsupported type":  make(chan int),
		"invalid marshaler": invalidUTF8JSON{},
		"invalid slice":     []string{"\xff"},
		"invalid struct":    struct{ S string }{"\xff"},
	} {
		if _, err := Canonical(in); err == nil {
			t.Errorf("Canonical(%s) succeeded, want a refusal", name)
		}
	}
}

// The canonical decoder refuses every structure Canonical's own encoder cannot
// produce: a truncated object or array, one closed by the wrong delimiter, and a
// delimiter that opens nothing.
func TestDecodeCanonicalRefusesMalformedStructures(t *testing.T) {
	requireCoverPkgGate(t)
	for name, raw := range map[string]string{
		"empty input":      "",
		"object cut after": `{`,
		"object not ended": `{"a":1]`,
		"array cut open":   `[`,
		"array not ended":  `[1}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeFirst(raw); err == nil {
				t.Errorf("decodeFirst(%q) succeeded, want a refusal", raw)
			}
		})
	}
	dec := json.NewDecoder(strings.NewReader("null"))
	_, err := decodeValue(dec, json.Delim('}'))
	wantPlanCode(t, err, tkerr.PlanInvalid)
}

// The writer refuses a value that is not a JSON value, a number that is not a
// number literal, and an array or object that holds one.
func TestWriteCanonicalRefusesValuesItCannotEncode(t *testing.T) {
	requireCoverPkgGate(t)
	var buf bytes.Buffer
	if err := writeCanonical(&buf, 3.5); err == nil || !strings.Contains(err.Error(), "is not a JSON value") {
		t.Errorf("writeCanonical(3.5) = %v, want a refusal naming the type", err)
	}
	if err := writeCanonical(&buf, json.Number("1 2")); err == nil || !strings.Contains(err.Error(), "not a JSON number") {
		t.Errorf("writeCanonical of an invalid number = %v, want a refusal", err)
	}
	if err := writeArray(&buf, []any{3.5}); err == nil {
		t.Error("writeArray accepted a value it cannot encode")
	}
	if err := writeObject(&buf, map[string]any{"k": 3.5}); err == nil {
		t.Error("writeObject accepted a value it cannot encode")
	}
	for _, s := range []string{"", "x", "1 2"} {
		if validNumber(s) {
			t.Errorf("validNumber(%q) = true, want false", s)
		}
	}
	if !validNumber("-1.5e3") {
		t.Error("validNumber refused a JSON number")
	}
}

// The text check stops at its depth bound instead of walking a value forever, and
// a value that is not there is valid text.
func TestValidTextStopsAtItsDepthBound(t *testing.T) {
	requireCoverPkgGate(t)
	if !validText(reflect.Value{}, 0) {
		t.Error("validText of no value = false, want true")
	}
	if !validText(reflect.ValueOf("x"), 65) {
		t.Error("validText below its depth bound = false, want true")
	}
}

// The body, the digest and the seal all report a plan whose text cannot be
// encoded, instead of sealing a plan nobody wrote.
func TestSealReportsAPlanItCannotEncode(t *testing.T) {
	requireCoverPkgGate(t)
	p := testPlan(t)
	p.Steps[0].Summary = "\xff"
	if _, err := Body(p); err == nil {
		t.Error("Body accepted invalid UTF-8")
	}
	if _, err := Digest(p); err == nil {
		t.Error("Digest accepted invalid UTF-8")
	}
	wantPlanCode(t, Seal(&p), tkerr.PlanInvalid)
}

// Arguments a tool could not have validated still get a stable ID: they are hashed
// as text, and an ID exists even when that text cannot be made canonical.
func TestNewIDHashesArgumentsThatAreNotJSON(t *testing.T) {
	requireCoverPkgGate(t)
	created := time.Date(2026, 10, 10, 9, 14, 3, 0, time.UTC)
	notJSON := json.RawMessage("not json")
	first := NewID("device_set_tags", notJSON, "prod", "cli", "tailkeeper", created)
	if again := NewID("device_set_tags", notJSON, "prod", "cli", "tailkeeper", created); again != first {
		t.Errorf("NewID is not stable for arguments that are not JSON: %s and %s", first, again)
	}
	if len(first) != 12 || !idPattern.MatchString(first) {
		t.Errorf("NewID = %q, want 12 lowercase hexadecimal digits", first)
	}
	invalid := json.RawMessage("\xff")
	got := NewID("device_set_tags", invalid, "prod", "cli", "tailkeeper", created)
	if len(got) != 12 || !idPattern.MatchString(got) {
		t.Errorf("NewID of arguments that are not UTF-8 = %q, want 12 lowercase hexadecimal digits", got)
	}
}

// An audit line carries the plan's identifiers, the tool and the verified
// approval, and never an argument or a summary: the closed metadata of design §14.
func TestAuditFieldsCarriesOnlyIdentifiersAndApproval(t *testing.T) {
	requireCoverPkgGate(t)
	p := testPlan(t)
	f := AuditFields(p, Approval{Approver: "signature", Principal: "owner@example.com", Assurance: "presence"})
	for key, want := range map[string]string{
		"context": "prod", "tailnet": "T1234CNTRL", "plan": p.ID, "digest": p.Digest,
		"tier": "escalation", "tool": "device_set_tags", "approver": "signature",
		"principal": "owner@example.com", "assurance": "presence",
	} {
		if got := f[key]; got != want {
			t.Errorf("AuditFields[%q] = %v, want %q", key, got, want)
		}
	}
	for _, forbidden := range []string{"args", "summary", "detail", "steps"} {
		if _, ok := f[forbidden]; ok {
			t.Errorf("AuditFields carries %q: %v", forbidden, f)
		}
	}
	empty := AuditFields(Plan{ID: p.ID}, Approval{})
	if _, ok := empty["approver"]; ok {
		t.Errorf("an unapproved plan's fields name an approver: %v", empty)
	}
	if _, ok := empty["tool"]; ok {
		t.Errorf("a plan with no steps names a tool: %v", empty)
	}
}

// The plans directory and the clock resolve from the store: a configured directory
// wins, and a store with no clock reads the real one.
func TestStoreResolvesItsDirectoryAndClock(t *testing.T) {
	requireCoverPkgGate(t)
	if got := Dir("/configured/plans", "/state"); got != "/configured/plans" {
		t.Errorf("Dir(configured) = %q, want the configured directory", got)
	}
	if got, want := Dir("", "/state"), filepath.Join("/state", "plans"); got != want {
		t.Errorf("Dir(default) = %q, want %q", got, want)
	}
	if got := (Store{Dir: t.TempDir()}).now(); time.Since(got) > time.Minute || got.After(time.Now().Add(time.Minute)) {
		t.Errorf("now() = %s, want the current time", got)
	}
}

// Save refuses a plan it cannot bind: an ID that is not an ID, no digest, and
// contents that cannot be canonical. SaveOnce passes the refusal on when there is
// no plan to return instead.
func TestSaveRefusesAnUnboundPlan(t *testing.T) {
	requireCoverPkgGate(t)
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	wantPlanCode(t, s.Save(Plan{ID: "not-an-id"}), tkerr.PlanInvalid)
	missingDigest := testPlan(t)
	missingDigest.Digest = ""
	wantPlanCode(t, s.Save(missingDigest), tkerr.PlanInvalid)
	unencodable := testPlan(t)
	unencodable.Steps[0].Summary = "\xff"
	wantPlanCode(t, s.Save(unencodable), tkerr.PlanInvalid)
	if _, _, err := s.SaveOnce(Plan{ID: "not-an-id"}); err == nil {
		t.Error("SaveOnce accepted a plan Save refuses")
	}
}

// The pending count is zero when the directory cannot be read, counts only live
// plans of the named requester, and a sweep of a directory that is not there is
// silent: one unreadable directory must not stop plans being made.
func TestPendingForCountsOnlyLivePlans(t *testing.T) {
	requireCoverPkgGate(t)
	missing := Store{Dir: filepath.Join(t.TempDir(), "missing")}
	if got := missing.pendingFor("cli", "tailkeeper"); got != 0 {
		t.Errorf("pendingFor on a missing directory = %d, want 0", got)
	}
	missing.sweep()
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	dead := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-2*time.Hour), at(t).Add(-time.Hour))
	if err := safefile.WritePrivate(s.path(dead.ID), sealedBytes(t, dead), nil); err != nil {
		t.Fatal(err)
	}
	if got := s.pendingFor("cli", "tailkeeper"); got != 0 {
		t.Errorf("pendingFor counted %d expired plans, want 0", got)
	}
	live := planFor(t, "0123456789ac", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	if err := s.Save(live); err != nil {
		t.Fatal(err)
	}
	if got := s.pendingFor("cli", "tailkeeper"); got != 1 {
		t.Errorf("pendingFor = %d, want 1", got)
	}
	if got := s.pendingFor("mcp", "claude-code"); got != 0 {
		t.Errorf("pendingFor of another requester = %d, want 0", got)
	}
}

// remove reports a file it cannot delete rather than claiming the plan is gone: a
// directory where a plan file should be cannot hold a plan.
func TestRemoveRefusesAFileItCannotDelete(t *testing.T) {
	requireCoverPkgGate(t)
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(s.Dir, "0123456789ab.json")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantPlanCode(t, s.remove("0123456789ab"), tkerr.Internal)
}

// Prune tolerates a missing directory, refuses one it cannot list, skips names
// that are not plan IDs, and reports a plan it could not remove.
func TestPruneHandlesMissingDirectoriesAndStrayFiles(t *testing.T) {
	requireCoverPkgGate(t)
	if res, err := (Store{Dir: filepath.Join(t.TempDir(), "missing")}).Prune(at(t)); err != nil || res.Plans != 0 {
		t.Errorf("Prune of a missing directory = %+v, %v, want no plans and no error", res, err)
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Store{Dir: notADir}).Prune(at(t)); err == nil {
		t.Error("Prune listed a regular file as a plans directory")
	}
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"notes.txt", "not-a-plan.json"} {
		if err := os.WriteFile(filepath.Join(s.Dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := s.Prune(at(t).Add(time.Hour)); err != nil || res.Plans != 0 {
		t.Errorf("Prune over stray files = %+v, %v, want no plans and no error", res, err)
	}
	old := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-72*time.Hour), at(t).Add(-48*time.Hour))
	if err := safefile.WritePrivate(s.path(old.ID), sealedBytes(t, old), nil); err != nil {
		t.Fatal(err)
	}
	sidecar := filepath.Join(s.Dir, old.ID+".used")
	if err := os.Mkdir(sidecar, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sidecar, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(at(t).Add(-24 * time.Hour)); err == nil {
		t.Error("Prune reported success when it could not remove a plan's sidecar")
	}
}

// A plan file that is not there, or cannot be read, is refused with the code that
// says which: loadFile refuses an ID of the wrong shape before it names a path.
func TestLoadRefusesMissingAndUnreadablePlanFiles(t *testing.T) {
	requireCoverPkgGate(t)
	s := storeAt(t)
	wantPlanCode(t, func() error { _, err := s.loadFile("../x"); return err }(), tkerr.PlanInvalid)
	wantPlanCode(t, func() error { _, err := s.Load("0123456789ab"); return err }(), tkerr.PlanInvalid)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.Dir, "0123456789ab.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("0123456789ab"); err == nil {
		t.Error("Load read a directory as a plan file")
	}
	wantPlanCode(t, func() error { _, err := s.LoadResult("0123456789ab"); return err }(), tkerr.PlanInvalid)
}

// State reports a store fault it cannot explain as pending, used or expired,
// instead of guessing at the plan's state.
func TestStateReportsAStoreFaultItCannotExplain(t *testing.T) {
	requireCoverPkgGate(t)
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	resultDir := filepath.Join(s.Dir, "0123456789ab.result.json")
	if err := os.Mkdir(resultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.State("0123456789ab"); err == nil {
		t.Error("State reported a state for a result file it could not read")
	}
	other := storeAt(t)
	if _, err := other.State("0123456789ab"); err == nil {
		t.Error("State reported a state for a plan that is not there")
	}
}

// Results and intent markers are canonical JSON too: a result holding text that is
// not UTF-8, or an intent hash that is not, is refused rather than written.
func TestSaveResultAndMarkIntentRefuseUnencodableText(t *testing.T) {
	requireCoverPkgGate(t)
	s := storeAt(t)
	wantPlanCode(t, s.SaveResult("0123456789ab", []Result{{Status: "\xff"}}), tkerr.PlanInvalid)
	wantPlanCode(t, (Store{Dir: ""}).SaveResult("0123456789ab", nil), tkerr.PlanInvalid)
	wantPlanCode(t, s.MarkIntent("not-an-id", IntentRecord{Seq: 1, Hash: "h"}), tkerr.PlanInvalid)
	wantPlanCode(t, s.MarkIntent("0123456789ab", IntentRecord{}), tkerr.PlanInvalid)
	wantPlanCode(t, s.MarkIntent("0123456789ab", IntentRecord{Seq: 1, Hash: "\xff"}), tkerr.PlanInvalid)
	wantPlanCode(t, (Store{Dir: ""}).MarkIntent("0123456789ab", IntentRecord{Seq: 1, Hash: "h"}), tkerr.PlanInvalid)
}

// A result file is read back as canonical JSON: a decode failure, a second value,
// and bytes that are not the canonical form are all refused.
func TestLoadResultRefusesMalformedFiles(t *testing.T) {
	requireCoverPkgGate(t)
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	path := s.resultPath("0123456789ab")
	for name, data := range map[string]string{
		"not JSON":      "not json",
		"unknown field": `[{"step":0,"zzz":1}]`,
		"second value":  `[]{}`,
		"not canonical": `[ ]`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			wantPlanCode(t, func() error { _, err := s.LoadResult("0123456789ab"); return err }(), tkerr.PlanInvalid)
		})
	}
	results := []Result{{Step: 0, Status: StatusApplied}}
	if err := s.SaveResult("0123456789ab", results); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadResult("0123456789ab"); err != nil || !reflect.DeepEqual(got, results) {
		t.Errorf("LoadResult = %+v, %v, want the saved results", got, err)
	}
}

// An intent marker is never replaced: one already there is kept, even when the
// write failed, and one that is not an IntentRecord is not an intent.
func TestMarkIntentKeepsAnExistingMarkerAndIntentRefusesGarbage(t *testing.T) {
	requireCoverPkgGate(t)
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(s.Dir, "0123456789ab.intent")
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkIntent("0123456789ab", IntentRecord{Seq: 1, Hash: "h"}); err != nil {
		t.Errorf("MarkIntent over an existing marker = %v, want the marker kept", err)
	}
	if _, ok := s.Intent("0123456789ab"); ok {
		t.Error("Intent read a directory as an intent record")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Intent("0123456789ab"); ok {
		t.Error("Intent read malformed JSON as an intent record")
	}
	if err := os.WriteFile(marker, []byte(`{"seq":0,"hash":"h"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Intent("0123456789ab"); ok {
		t.Error("Intent accepted a record that names no audit line")
	}
}

// The run marker is taken exclusively: one child wins, a second is plan_used, and
// a store that cannot hold it says why.
func TestClaimRunTakesTheMarkerOnce(t *testing.T) {
	requireCoverPkgGate(t)
	wantPlanCode(t, (Store{Dir: ""}).ClaimRun("0123456789ab"), tkerr.PlanInvalid)
	s := storeAt(t)
	if err := s.ClaimRun("0123456789ab"); err != nil {
		t.Fatalf("ClaimRun: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(s.Dir, "0123456789ab.ran"))
	if err != nil || string(got) != "ran\n" {
		t.Errorf("run marker = %q, %v, want ran\\n", got, err)
	}
	wantPlanCode(t, s.ClaimRun("0123456789ab"), tkerr.PlanUsed)
}

// SaveSignature refuses an empty signature and a store with no directory, and
// reads a signature path it cannot inspect as a fault rather than an empty one.
func TestSaveSignatureRefusesEmptyAndUninspectablePaths(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	s := storeAt(t)
	wantPlanCode(t, s.SaveSignature("0123456789ab", nil), tkerr.PlanInvalid)
	wantPlanCode(t, (Store{Dir: ""}).SaveSignature("0123456789ab", []byte("sig")), tkerr.PlanInvalid)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.Dir, 0o700) })
	if err := s.SaveSignature("0123456789ab", []byte("sig")); err == nil {
		t.Error("SaveSignature wrote into a directory it could not inspect")
	}
}

// replacePrivate reports a directory that is not there instead of writing a
// temporary file somewhere else.
func TestReplacePrivateRefusesAMissingDirectory(t *testing.T) {
	requireCoverPkgGate(t)
	path := filepath.Join(t.TempDir(), "missing", "plan")
	wantPlanCode(t, replacePrivate(path, []byte("data")), tkerr.Internal)
}

// MarkUsed refuses a store with no directory and a marker that cannot be read or
// written; an existing marker is plan_used, tested in plan_test.go.
func TestMarkUsedRefusesAStoreItCannotWrite(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	wantPlanCode(t, (Store{Dir: ""}).MarkUsed("0123456789ab"), tkerr.PlanInvalid)
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.Dir, 0o700) })
	if err := s.MarkUsed("0123456789ab"); err == nil {
		t.Error("MarkUsed claimed a marker it could not inspect")
	}
}

// ReleaseUsed refuses a malformed ID and reports a marker it cannot remove: a
// claim left behind is a fact the caller must know about.
func TestReleaseUsedRefusesABadIDAndAnUnremovableMarker(t *testing.T) {
	requireCoverPkgGate(t)
	s := storeAt(t)
	wantPlanCode(t, s.ReleaseUsed("../x"), tkerr.PlanInvalid)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(s.Dir, "0123456789ab.used")
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(marker, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantPlanCode(t, s.ReleaseUsed("0123456789ab"), tkerr.Internal)
}

// The plans directory is created under a parent that exists: a path through a
// regular file is reported, never read as an empty directory.
func TestPrepareDirRefusesAPathThroughAFile(t *testing.T) {
	requireCoverPkgGate(t)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: filepath.Join(file, "plans")}
	wantPlanCode(t, s.prepareDir(), tkerr.Internal)
	wantPlanCode(t, (Store{Dir: ""}).prepareDir(), tkerr.PlanInvalid)
}

// endsAtEOF refuses input that holds a syntax error after the first value, not
// only a second well-formed one.
func TestEndsAtEOFRefusesATrailingSyntaxError(t *testing.T) {
	requireCoverPkgGate(t)
	dec := json.NewDecoder(strings.NewReader("{} {"))
	var extra any
	if err := dec.Decode(&extra); err != nil {
		t.Fatalf("the first value did not decode: %v", err)
	}
	if err := endsAtEOF(dec); err == nil {
		t.Error("endsAtEOF accepted a trailing syntax error")
	}
}

// A marker that cannot be written and is not there afterwards is an error: the
// child must not read the plan as intended when the write failed.
func TestMarkIntentReportsAMarkerItCouldNotWrite(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.Dir, 0o700) })
	if err := s.MarkIntent("0123456789ab", IntentRecord{Seq: 1, Hash: "h"}); err == nil {
		t.Error("MarkIntent reported an intent marker it could not write")
	}
}

// MarkUsed reports a marker it could neither write nor find: the plan is not
// claimed, and the caller must not run it.
func TestMarkUsedReportsAMarkerItCouldNotWrite(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.Dir, 0o700) })
	if err := s.MarkUsed("0123456789ab"); err == nil {
		t.Error("MarkUsed reported a claim it could not record")
	}
}

// ClaimRun refuses an ID of the wrong shape and a directory it cannot write in: a
// second child may only be refused because another one holds the marker.
func TestClaimRunRefusesABadIDAndAnUnwritableDirectory(t *testing.T) {
	requireCoverPkgGate(t)
	skipAsRoot(t)
	wantPlanCode(t, (Store{Dir: t.TempDir()}).ClaimRun("../x"), tkerr.PlanInvalid)
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.Dir, 0o700) })
	if err := s.ClaimRun("0123456789ab"); err == nil {
		t.Error("ClaimRun took a marker in a directory it could not write in")
	}
}

// When a rename over the target is refused (as Windows refuses it), the file is
// removed first and the write completes; a target that cannot be removed is
// reported, never silently skipped.
func TestReplacePrivateFallsBackWhenRenameIsRefused(t *testing.T) {
	requireCoverPkgGate(t)
	empty := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replacePrivate(empty, []byte("data")); err != nil {
		t.Fatalf("replacePrivate over an empty directory = %v, want the fallback to write it", err)
	}
	got, err := os.ReadFile(empty)
	if err != nil || string(got) != "data" {
		t.Errorf("the fallback wrote %q, %v, want data", got, err)
	}
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replacePrivate(blocked, []byte("data")); err == nil {
		t.Error("replacePrivate reported success over a target it could not replace")
	}
}

// R7: an approval that used the password-as-presence opt-in records it, and an
// approval without it records nothing.
func TestAuditFieldsRecordPasswordAsPresence(t *testing.T) {
	requireCoverPkgGate(t)
	p := testPlan(t)
	on := AuditFields(p, Approval{Approver: "touchid", Principal: "touchid:0123456789abcdef",
		Assurance: "presence", PasswordAsPresence: true})
	if got, ok := on["passwordAsPresence"]; !ok || got != true {
		t.Errorf("AuditFields[passwordAsPresence] = %v, present %v, want true", got, ok)
	}
	off := AuditFields(p, Approval{Approver: "touchid", Principal: "touchid:0123456789abcdef",
		Assurance: "presence"})
	if got, ok := off["passwordAsPresence"]; ok {
		t.Errorf("AuditFields carries passwordAsPresence %v for an approval without it", got)
	}
}

// R7: Approval's JSON spelling is passwordAsPresence, and an approval that did
// not use the opt-in omits the member entirely. S3 persists the approval, so the
// spelling is pinned here rather than discovered when it is first written.
func TestXApprovalJSONSpelling(t *testing.T) {
	requireCoverPkgGate(t)
	if passwordAsPresenceField != "passwordAsPresence" {
		t.Fatalf("the approval's password-as-presence member is %q, want passwordAsPresence", passwordAsPresenceField)
	}
	b, err := json.Marshal(Approval{Approver: "touchid", PasswordAsPresence: true})
	if err != nil {
		t.Fatalf("marshal the approval: %v", err)
	}
	if !strings.Contains(string(b), `"passwordAsPresence":true`) {
		t.Fatalf("Approval marshals as %s", b)
	}
	b, err = json.Marshal(Approval{Approver: "touchid"})
	if err != nil {
		t.Fatalf("marshal the approval: %v", err)
	}
	if strings.Contains(string(b), "assword") {
		t.Fatalf("Approval marshals as %s", b)
	}
}
