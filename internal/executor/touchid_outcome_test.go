//go:build !windows

package executor

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

type deniedTestApp struct {
	results []plan.Result
}

func (a *deniedTestApp) RecordIntent(plan.Plan, plan.Approval) (plan.IntentRecord, error) {
	return plan.IntentRecord{}, nil
}

func (a *deniedTestApp) RecordResult(_ plan.Plan, _ plan.Approval, r plan.Result) error {
	a.results = append(a.results, r)
	return nil
}

func (a *deniedTestApp) GateConfig() (config.Gate, string) {
	return config.Gate{}, ""
}

func (a *deniedTestApp) WriteProvider() (config.Provider, bool) {
	return config.Provider{}, false
}

func (a *deniedTestApp) ContextName() string {
	return "test"
}

func TestTouchIDDeniedMarkerFailureOnWritableStoreKeepsClaim(t *testing.T) {
	const planID = "0123456789ab"
	st := plan.Store{Dir: filepath.Join(t.TempDir(), "plans")}
	if err := st.MarkUsed(planID); err != nil {
		t.Fatalf("MarkUsed: %v", err)
	}
	injectedErr := errors.New("disk full writing deny marker")
	app := &deniedTestApp{}
	r := touchIDRun{
		a:          app,
		st:         st,
		p:          plan.Plan{ID: planID},
		markDenied: func(string) error { return injectedErr },
	}

	err := r.denied()
	if got := tkerr.From(err).Code; got != tkerr.ApprovalDenied {
		t.Fatalf("code = %s, want %s (err = %v)", got, tkerr.ApprovalDenied, err)
	}
	if !errors.Is(err, injectedErr) {
		t.Errorf("err %v does not wrap injected marker error %v", err, injectedErr)
	}
	if st.Denied(planID) {
		t.Error("deny marker exists although markDenied failed")
	}
	if !st.Used(planID) {
		t.Error("claim was released although markDenied failed")
	}
	if len(app.results) != 1 || app.results[0].Status != plan.StatusDenied {
		t.Errorf("recorded results = %+v, want one denied result", app.results)
	}
	// Anti-vacuous proof: the store directory is writable, so only the
	// markErr == nil guard prevented denied() from releasing the claim.
	if err := st.ReleaseUsed(planID); err != nil {
		t.Fatalf("store was not writable for ReleaseUsed: %v", err)
	}
	if st.Used(planID) {
		t.Error("claim remained after explicit ReleaseUsed on writable store")
	}
}
