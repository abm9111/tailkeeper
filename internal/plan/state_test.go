//go:build !windows

package plan

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/safefile"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// at is a fixed clock for the store tests: noon on the day testPlan was made.
func at(t *testing.T) time.Time {
	t.Helper()
	return time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
}

func storeAt(t *testing.T) Store {
	t.Helper()
	return Store{Dir: filepath.Join(t.TempDir(), "plans"), Now: func() time.Time { return at(t) }}
}

// planFor is a sealed one-step plan with the given ID, requester, creation and
// expiry, so a test can fill a directory with plans that differ only where it says.
func planFor(t *testing.T, id, kind, client string, created, expires time.Time) Plan {
	t.Helper()
	p := testPlan(t)
	p.ID, p.Created, p.Expires = id, created, expires
	p.Requester = Requester{Kind: kind, Client: client}
	if err := Seal(&p); err != nil {
		t.Fatal(err)
	}
	return p
}

// Every store method refuses an ID that could name a path outside the plans
// directory: a dot, a slash and a name that only looks like an ID.
func TestPlanIDsThatCouldNameAPathAreRefused(t *testing.T) {
	s := storeAt(t)
	for _, id := range []string{".", "..", "/", "0123456789a/", "0123456789a.", "../0123456789ab", "0123456789ab/../x", "0123456789ab\n"} {
		if _, err := s.Load(id); err == nil {
			t.Errorf("Load(%q) succeeded", id)
		} else if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanInvalid {
			t.Errorf("Load(%q) = %v, want plan_invalid", id, err)
		}
		if s.SignedPath(id) != "" {
			t.Errorf("SignedPath(%q) = %q, want none", id, s.SignedPath(id))
		}
		if s.Used(id) {
			t.Errorf("Used(%q) is true", id)
		}
		if s.Exists(id) {
			t.Errorf("Exists(%q) is true", id)
		}
	}
}

// A status a child reports that this format does not know, and a plan with no
// result at all, are outcome_unknown: only a read of the target can say the write
// did not land, so nothing may claim it applied.
func TestAppliedStatusNeverClaimsAnEmptyOrUnknownResultApplied(t *testing.T) {
	p := testPlan(t)
	if got := AppliedStatus(p); got != StatusOutcomeUnknown {
		t.Errorf("AppliedStatus of a plan with no result = %q, want outcome_unknown", got)
	}
	for _, c := range []struct{ stored, want string }{
		{"applied", StatusApplied},
		{"failed", StatusFailed},
		{"outcome_unknown", StatusOutcomeUnknown},
		{"partially_applied", StatusOutcomeUnknown},
		{"", StatusOutcomeUnknown},
		{"Applied", StatusOutcomeUnknown},
	} {
		p.Results = []Result{{Step: 0, Status: c.stored}}
		if got := AppliedStatus(p); got != c.want {
			t.Errorf("AppliedStatus of %q = %q, want %q", c.stored, got, c.want)
		}
		if got := NormaliseStatus(c.stored); got != c.want {
			t.Errorf("NormaliseStatus(%q) = %q, want %q", c.stored, got, c.want)
		}
	}
}

// State is read from the files beside the plan, never from the plan file: a
// persisted result wins, then the used marker, then expiry, then pending.
func TestStateReadsTheResultThenTheMarkers(t *testing.T) {
	s := storeAt(t)
	p := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-time.Hour), at(t).Add(time.Hour))
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	st, err := s.State(p.ID)
	if err != nil || st.Status != StatusPending || st.Plan.ID != p.ID {
		t.Fatalf("State = %+v, %v, want pending with the plan", st, err)
	}
	if err := s.MarkUsed(p.ID); err != nil {
		t.Fatal(err)
	}
	if st, err = s.State(p.ID); err != nil || st.Status != StatusUsed {
		t.Fatalf("State after MarkUsed = %+v, %v, want used", st, err)
	}
	if err := s.SaveResult(p.ID, []Result{{Step: 0, Status: "failed", Detail: "token_rejected"}}); err != nil {
		t.Fatal(err)
	}
	if st, err = s.State(p.ID); err != nil || st.Status != StatusFailed {
		t.Fatalf("State after a result = %+v, %v, want failed", st, err)
	}
	if err := s.SaveResult(p.ID, []Result{{Step: 0, Status: "odd"}}); err != nil {
		t.Fatal(err)
	}
	if st, err = s.State(p.ID); err != nil || st.Status != StatusOutcomeUnknown {
		t.Fatalf("State after an unknown result = %+v, %v, want outcome_unknown", st, err)
	}
}

// An expired plan is what Load refuses, so State reports it as expired rather than
// as an error.
func TestStateReportsAnExpiredPlan(t *testing.T) {
	s := storeAt(t)
	p := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-2*time.Hour), at(t).Add(-time.Hour))
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	st, err := s.State(p.ID)
	if err != nil || st.Status != StatusExpired {
		t.Fatalf("State = %+v, %v, want expired", st, err)
	}
}

// A save sweeps the plans that are past their expiry, with every sidecar one of
// them left: an expired plan is no approval and no audit.
func TestSaveSweepsExpiredPlansAndTheirSidecars(t *testing.T) {
	s := storeAt(t)
	dead := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-48*time.Hour), at(t).Add(-time.Hour))
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(s.path(dead.ID), sealedBytes(t, dead), nil); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".json.sig", ".used", ".intent", ".ran", ".result.json"} {
		if err := safefile.WritePrivate(filepath.Join(s.Dir, dead.ID+suffix), []byte("x\n"), nil); err != nil {
			t.Fatal(err)
		}
	}
	fresh := planFor(t, "0123456789ac", "cli", "tailkeeper", at(t), at(t).Add(24*time.Hour))
	if err := s.Save(fresh); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".json", ".json.sig", ".used", ".intent", ".ran", ".result.json"} {
		if _, err := os.Lstat(filepath.Join(s.Dir, dead.ID+suffix)); err == nil {
			t.Errorf("the expired plan's %s was not swept", suffix)
		}
	}
	if !s.Exists(fresh.ID) {
		t.Error("the fresh plan is missing")
	}
}

func sealedBytes(t *testing.T, p Plan) []byte {
	t.Helper()
	b, err := Canonical(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// One requester may have fifty plans waiting for an approval. A fifty-first is
// write_limit_exceeded, so a flood cannot fill the disk or bury the owner's queue;
// another requester, and a plan already approved, are not counted.
func TestSaveRefusesFiftyOnePendingPlansForOneRequester(t *testing.T) {
	s := storeAt(t)
	for i := 0; i < MaxPendingPerRequester; i++ {
		p := planFor(t, fmt.Sprintf("%012x", i), "mcp", "claude-code", at(t), at(t).Add(time.Hour))
		if err := s.Save(p); err != nil {
			t.Fatalf("plan %d: %v", i, err)
		}
	}
	over := planFor(t, "0123456789ab", "mcp", "claude-code", at(t), at(t).Add(time.Hour))
	err := s.Save(over)
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.WriteLimitExceeded {
		t.Fatalf("the fifty-first plan = %v, want write_limit_exceeded", err)
	}
	other := planFor(t, "0123456789ac", "mcp", "another-client", at(t), at(t).Add(time.Hour))
	if err := s.Save(other); err != nil {
		t.Errorf("another requester's plan was refused: %v", err)
	}
	// An approved plan is not waiting for anything, so it does not count.
	approved := planFor(t, "0123456789ad", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	if err := s.Save(approved); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSignature(approved.ID, []byte("signature\n")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxPendingPerRequester-1; i++ {
		p := planFor(t, fmt.Sprintf("f%011x", i), "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
		if err := s.Save(p); err != nil {
			t.Fatalf("cli plan %d: %v", i, err)
		}
	}
	last := planFor(t, "0123456789ae", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	if err := s.Save(last); err != nil {
		t.Errorf("the fiftieth pending cli plan was refused: %v", err)
	}
}

// Releasing the used marker lets a plan run that never recorded an intent: the
// claim is taken before the intent line so a parallel apply cannot both write.
func TestReleaseUsedLetsAPlanRunAgain(t *testing.T) {
	s := storeAt(t)
	p := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUsed(p.ID); err != nil {
		t.Fatal(err)
	}
	if !s.Used(p.ID) {
		t.Fatal("MarkUsed did not mark the plan")
	}
	if err := s.ReleaseUsed(p.ID); err != nil {
		t.Fatalf("ReleaseUsed: %v", err)
	}
	if s.Used(p.ID) {
		t.Error("the plan is still used after ReleaseUsed")
	}
	if err := s.ReleaseUsed(p.ID); err != nil {
		t.Errorf("releasing an unused plan = %v, want nil", err)
	}
	if err := s.MarkUsed(p.ID); err != nil {
		t.Errorf("MarkUsed after a release = %v", err)
	}
}

// Prune removes the plans that expired before the window, and keeps the rest: a
// plan is kept long enough to read its result.
func TestPruneRemovesOnlyPlansExpiredBeforeTheWindow(t *testing.T) {
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	old := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-72*time.Hour), at(t).Add(-48*time.Hour))
	recent := planFor(t, "0123456789ac", "cli", "tailkeeper", at(t).Add(-25*time.Hour), at(t).Add(-time.Hour))
	for _, p := range []Plan{old, recent} {
		if err := safefile.WritePrivate(s.path(p.ID), sealedBytes(t, p), nil); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.Prune(at(t).Add(-24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Plans != 1 {
		t.Errorf("pruned %d plans, want 1", res.Plans)
	}
	if s.Exists(old.ID) {
		t.Error("a plan expired 48 hours ago was kept")
	}
	if !s.Exists(recent.ID) {
		t.Error("a plan expired an hour ago was pruned")
	}
}

// SaveOnce is the idempotent write two identical calls make at once: the second
// gets the plan that is already there, not an error, and the file is not replaced.
func TestSaveOnceReturnsThePlanThatIsAlreadyThere(t *testing.T) {
	s := storeAt(t)
	p := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	got, existing, err := s.SaveOnce(p)
	if err != nil || existing || got.ID != p.ID {
		t.Fatalf("SaveOnce = %+v, %v, %v, want the plan written", got, existing, err)
	}
	again, existing, err := s.SaveOnce(p)
	if err != nil || !existing || again.ID != p.ID || again.Digest != p.Digest {
		t.Fatalf("second SaveOnce = %+v, %v, %v, want the plan that was already there", again, existing, err)
	}
	if _, err := s.Load(p.ID); err != nil {
		t.Errorf("the plan is unreadable after two saves: %v", err)
	}
}

// A deny is a marker file in the plans directory, private like every file beside a
// plan, so a restarted process still finds it.
func TestMarkDeniedWritesAPrivateMarker(t *testing.T) {
	s := storeAt(t)
	p := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if s.Denied(p.ID) {
		t.Fatal("a plan nobody denied is denied")
	}
	if err := s.MarkDenied(p.ID); err != nil {
		t.Fatalf("MarkDenied: %v", err)
	}
	if !s.Denied(p.ID) {
		t.Fatal("Denied is false after MarkDenied")
	}
	marker := filepath.Join(s.Dir, p.ID+".denied")
	info, err := os.Lstat(marker)
	if err != nil {
		t.Fatalf("the marker is not at %s: %v", marker, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("the marker's mode is %v, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(marker) //nolint:gosec // G304: the path is the test's own plans directory
	if err != nil || string(data) != "denied\n" {
		t.Errorf("the marker holds %q, %v, want \"denied\\n\"", data, err)
	}
	if !(Store{Dir: s.Dir}).Denied(p.ID) {
		t.Error("a second store over the same directory does not see the marker")
	}
}

// A second MarkDenied finds the marker and says nothing; an ID that is not 12
// lowercase hexadecimal digits names no path and is plan_invalid.
func TestMarkDeniedIsIdempotentAndRefusesAMalformedID(t *testing.T) {
	s := storeAt(t)
	if err := s.MarkDenied("0123456789ab"); err != nil {
		t.Fatalf("first MarkDenied: %v", err)
	}
	if err := s.MarkDenied("0123456789ab"); err != nil {
		t.Fatalf("second MarkDenied: %v", err)
	}
	for _, id := range []string{"", ".", "../0123456789ab", "0123456789AB", "0123456789a", "0123456789ab\n"} {
		err := s.MarkDenied(id)
		if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanInvalid {
			t.Errorf("MarkDenied(%q) = %v, want plan_invalid", id, err)
		}
		if s.Denied(id) {
			t.Errorf("Denied(%q) is true", id)
		}
	}
}

// A denied plan is denied before it is used and before it is pending, and a
// deny outranks an expiry: nobody applies a plan a person refused.
func TestStateReportsDeniedAfterAResultAndBeforeUsed(t *testing.T) {
	s := storeAt(t)
	p := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-time.Hour), at(t).Add(time.Hour))
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUsed(p.ID); err != nil {
		t.Fatal(err)
	}
	if st, err := s.State(p.ID); err != nil || st.Status != StatusUsed {
		t.Fatalf("State of a used plan = %+v, %v, want used", st, err)
	}
	if err := s.MarkDenied(p.ID); err != nil {
		t.Fatal(err)
	}
	if st, err := s.State(p.ID); err != nil || st.Status != StatusDenied {
		t.Fatalf("State of a denied, used plan = %+v, %v, want denied", st, err)
	}
	expired := planFor(t, "0123456789ac", "cli", "tailkeeper", at(t).Add(-2*time.Hour), at(t).Add(-time.Hour))
	if err := s.Save(expired); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDenied(expired.ID); err != nil {
		t.Fatal(err)
	}
	if st, err := s.State(expired.ID); err != nil || st.Status != StatusDenied {
		t.Fatalf("State of a denied, expired plan = %+v, %v, want denied", st, err)
	}
}

// A persisted result is what happened, so it wins over a marker: a plan that was
// written is applied (or failed, or unknown) whatever else sits beside it.
func TestStateResultWinsOverDenied(t *testing.T) {
	s := storeAt(t)
	p := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t).Add(-time.Hour), at(t).Add(time.Hour))
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDenied(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveResult(p.ID, []Result{{Step: 0, Status: StatusApplied, HTTPStatus: 200}}); err != nil {
		t.Fatal(err)
	}
	if st, err := s.State(p.ID); err != nil || st.Status != StatusApplied {
		t.Fatalf("State = %+v, %v, want the persisted applied result", st, err)
	}
}

// remove, which the sweep and Prune use, takes the denied marker with the plan's
// other files; a marker left behind would outlive the plan it names.
func TestRemoveDeletesTheDeniedMarker(t *testing.T) {
	s := storeAt(t)
	marker := func(id string) string { return filepath.Join(s.Dir, id+".denied") }
	direct := planFor(t, "0123456789ab", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	if err := s.Save(direct); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDenied(direct.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.remove(direct.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := os.Lstat(marker(direct.ID)); err == nil {
		t.Error("remove left the denied marker")
	}
	// A save sweeps an expired plan with its marker.
	swept := planFor(t, "0123456789ac", "cli", "tailkeeper", at(t).Add(-48*time.Hour), at(t).Add(-time.Hour))
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(s.path(swept.ID), sealedBytes(t, swept), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDenied(swept.ID); err != nil {
		t.Fatal(err)
	}
	fresh := planFor(t, "0123456789ad", "cli", "tailkeeper", at(t), at(t).Add(time.Hour))
	if err := s.Save(fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker(swept.ID)); err == nil {
		t.Error("the sweep left the denied marker of an expired plan")
	}
	// Prune removes it too.
	old := planFor(t, "0123456789ae", "cli", "tailkeeper", at(t).Add(-72*time.Hour), at(t).Add(-48*time.Hour))
	if err := safefile.WritePrivate(s.path(old.ID), sealedBytes(t, old), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDenied(old.ID); err != nil {
		t.Fatal(err)
	}
	if res, err := s.Prune(at(t).Add(-24 * time.Hour)); err != nil || res.Plans != 1 {
		t.Fatalf("Prune = %+v, %v, want one plan", res, err)
	}
	if _, err := os.Lstat(marker(old.ID)); err == nil {
		t.Error("Prune left the denied marker")
	}
}

// A plan a person denied waits for nothing, so it does not count toward the
// requester's fifty.
func TestADeniedPlanIsNotCountedAsPending(t *testing.T) {
	s := storeAt(t)
	for i := 0; i < MaxPendingPerRequester; i++ {
		p := planFor(t, fmt.Sprintf("%012x", i), "mcp", "claude-code", at(t), at(t).Add(time.Hour))
		if err := s.Save(p); err != nil {
			t.Fatalf("plan %d: %v", i, err)
		}
	}
	over := planFor(t, "0123456789ab", "mcp", "claude-code", at(t), at(t).Add(time.Hour))
	if e, ok := tkerr.As(s.Save(over)); !ok || e.Code != tkerr.WriteLimitExceeded {
		t.Fatalf("the fifty-first plan = %v, want write_limit_exceeded", e)
	}
	if err := s.MarkDenied(fmt.Sprintf("%012x", 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(over); err != nil {
		t.Errorf("a plan was refused although one of the fifty was denied: %v", err)
	}
}

// not_run and denied are plan states and audit statuses, never results: a result
// that names one is unknown, as every status this format does not know is.
func TestNotRunAndDeniedAreNeverResultStatuses(t *testing.T) {
	if StatusNotRun != "not_run" || StatusDenied != "denied" {
		t.Fatalf("StatusNotRun %q and StatusDenied %q are the audit spellings not_run and denied", StatusNotRun, StatusDenied)
	}
	for _, status := range []string{StatusNotRun, StatusDenied} {
		if got := NormaliseStatus(status); got != StatusOutcomeUnknown {
			t.Errorf("NormaliseStatus(%q) = %q, want outcome_unknown", status, got)
		}
		p := Plan{Results: []Result{{Status: status}}}
		if got := AppliedStatus(p); got != StatusOutcomeUnknown {
			t.Errorf("AppliedStatus of a %q result = %q, want outcome_unknown", status, got)
		}
	}
}

// A marker that cannot be written is an error the caller must see: the executor keeps
// the claim then, because a deny that was not stored must not be forgotten.
func TestMarkDeniedReportsAMarkerItCannotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whose mode denies others")
	}
	s := storeAt(t)
	if err := s.prepareDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.Dir, 0o700) })
	if err := s.MarkDenied("0123456789ab"); err == nil {
		t.Fatal("MarkDenied reported a marker it could not write")
	}
	if s.Denied("0123456789ab") {
		t.Error("the plan reads denied without a marker")
	}
}
