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
