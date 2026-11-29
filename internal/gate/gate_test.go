package gate_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func approved() plan.Plan {
	return plan.Plan{
		Version:       plan.Version,
		ID:            "0123456789ab",
		EffectiveTier: "escalation",
		Expires:       now.Add(time.Hour),
		Steps:         []plan.Step{{Tool: "device_set_tags", Tier: "escalation"}},
		Approval: &plan.Approval{Approver: "signature", Principal: "owner@example.com",
			Assurance: "presence", At: now.Add(-time.Minute)},
	}
}

func wantCode(t *testing.T, err error, code tkerr.Code) *tkerr.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("Check = nil, want %s", code)
	}
	e := tkerr.From(err)
	if e.Code != code {
		t.Fatalf("Check = %v (%s), want %s", err, e.Code, code)
	}
	return e
}

func TestKillSwitchStopsAnApprovedPlan(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(gate.KillSwitchPath(dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := gate.Check(approved(), now, config.Gate{}, dir)
	_ = wantCode(t, err, tkerr.KillSwitch)
}

func TestExpiredApprovalStops(t *testing.T) {
	p := approved()
	p.Expires = now.Add(-time.Second)
	err := gate.Check(p, now, config.Gate{}, t.TempDir())
	_ = wantCode(t, err, tkerr.PlanExpired)
}

func TestSessionBelowPresenceMinimumStops(t *testing.T) {
	p := approved()
	p.Approval.Assurance = "session"
	cfg := config.Gate{MinAssurance: map[string]string{"escalation": config.AssurancePresence}}
	err := gate.Check(p, now, cfg, t.TempDir())
	e := wantCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "assurance") {
		t.Errorf("message %q does not say the approval's assurance is too weak", e.Message)
	}
}

func TestUnknownApproverStops(t *testing.T) {
	p := approved()
	p.Approval.Approver = "dialog"
	err := gate.Check(p, now, config.Gate{}, t.TempDir())
	_ = wantCode(t, err, tkerr.ApprovalDenied)
}

// In this slice every write tier defaults to session: no automation approver
// exists, so a policy allow rule cannot approve a plan. gate.minAssurance may
// raise a tier, and MinAssurance reports which level Check will enforce.
func TestMinAssuranceDefaultsToSession(t *testing.T) {
	for _, tier := range []string{"reversible", "escalation", "irreversible"} {
		if got := gate.MinAssurance(config.Gate{}, tier); got != config.AssuranceSession {
			t.Errorf("MinAssurance(%q) = %q, want %q", tier, got, config.AssuranceSession)
		}
	}
	cfg := config.Gate{MinAssurance: map[string]string{"irreversible": config.AssurancePresence}}
	if got := gate.MinAssurance(cfg, "irreversible"); got != config.AssurancePresence {
		t.Errorf("MinAssurance with a configured override = %q, want %q", got, config.AssurancePresence)
	}
}
