package gate_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func approval() plan.Approval {
	return plan.Approval{Approver: "signature", Principal: "owner@example.com",
		Assurance: "presence", At: now.Add(-time.Minute)}
}

func approved() plan.Plan {
	return plan.Plan{
		Version:       plan.Version,
		ID:            "0123456789ab",
		EffectiveTier: "escalation",
		Expires:       now.Add(time.Hour),
		Steps:         []plan.Step{{Tool: "device_set_tags", Tier: "escalation"}},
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
	err := gate.Check(approved(), approval(), now, config.Gate{}, dir)
	_ = wantCode(t, err, tkerr.KillSwitch)
}

// A dangling symbolic link is present: the owner put an entry there, so writes stop
// rather than a lookup that follows the link saying the marker is gone.
func TestDanglingKillSwitchSymlinkStops(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "missing"), gate.KillSwitchPath(dir)); err != nil {
		t.Skipf("this file system cannot make a symbolic link: %v", err)
	}
	err := gate.Check(approved(), approval(), now, config.Gate{}, dir)
	_ = wantCode(t, err, tkerr.KillSwitch)
}

// There is no gate without a state directory: a check that cannot look for the
// kill switch fails closed.
func TestEmptyStateDirectoryStops(t *testing.T) {
	err := gate.Check(approved(), approval(), now, config.Gate{}, "")
	_ = wantCode(t, err, tkerr.KillSwitch)
}

func TestExpiredApprovalStops(t *testing.T) {
	p := approved()
	p.Expires = now.Add(-time.Second)
	err := gate.Check(p, approval(), now, config.Gate{}, t.TempDir())
	_ = wantCode(t, err, tkerr.PlanExpired)
}

// The approval is the one the signer verified; a plan file's own Approval field is
// never consulted, so a plan that carries one without a verified signature is
// stopped.
func TestPlanApprovalFieldIsNotAnApproval(t *testing.T) {
	p := approved()
	p.Approval = &plan.Approval{Approver: "signature", Principal: "owner@example.com", Assurance: "presence"}
	err := gate.Check(p, plan.Approval{}, now, config.Gate{}, t.TempDir())
	_ = wantCode(t, err, tkerr.SignatureRequired)
}

func TestSessionBelowPresenceMinimumStops(t *testing.T) {
	a := approval()
	a.Assurance = "session"
	cfg := config.Gate{MinAssurance: map[string]string{"escalation": config.AssurancePresence}}
	err := gate.Check(approved(), a, now, cfg, t.TempDir())
	e := wantCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "assurance") {
		t.Errorf("message %q does not say the approval's assurance is too weak", e.Message)
	}
}

// An assurance the code does not know can never satisfy a minimum. The old table
// gave it zero and let a minimum it also did not know compare equal.
func TestUnknownAssuranceLevelsStop(t *testing.T) {
	for name, c := range map[string]struct {
		a   plan.Approval
		cfg config.Gate
	}{
		"approval assurance": {
			a:   plan.Approval{Approver: "signature", Assurance: "superuser"},
			cfg: config.Gate{MinAssurance: map[string]string{"escalation": "superuser"}},
		},
		"configured minimum": {
			a:   approval(),
			cfg: config.Gate{MinAssurance: map[string]string{"escalation": "superuser"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := gate.Check(approved(), c.a, now, c.cfg, t.TempDir())
			_ = wantCode(t, err, tkerr.ApprovalDenied)
		})
	}
}

func TestUnknownApproverStops(t *testing.T) {
	a := approval()
	a.Approver = "dialog"
	err := gate.Check(approved(), a, now, config.Gate{}, t.TempDir())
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

// The kill switch fails closed: a marker that cannot be looked for because the
// state directory or the marker itself cannot be read stops the write. Only a
// missing marker lets it through.
func TestUnreadableKillSwitchStops(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a mode-0000 directory does not deny the owner access on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory with no permissions")
	}
	state := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(state, 0o700) })
	err := gate.Check(approved(), approval(), now, config.Gate{}, state)
	_ = wantCode(t, err, tkerr.KillSwitch)
	on, kerr := gate.KillSwitchOn(state)
	if !on || kerr == nil {
		t.Errorf("KillSwitchOn = %v, %v, want on with an error", on, kerr)
	}
}

func touchIDApproval() plan.Approval {
	return plan.Approval{Approver: "touchid", Principal: "touchid:0123456789abcdef",
		Assurance: "presence", At: now.Add(-time.Minute)}
}

// The Touch ID approver is the second kind the gate accepts: a presence
// approval for an escalation plan passes exactly as a signature approval does.
func TestTouchIDApproverPassesGate(t *testing.T) {
	if err := gate.Check(approved(), touchIDApproval(), now, config.Gate{}, t.TempDir()); err != nil {
		t.Fatalf("Check with a touchid approval = %v, want nil", err)
	}
}

// A key-P approval is session assurance and stops at a presence minimum. The
// refusal must be the assurance comparison, not the approver name.
func TestTouchIDSessionBelowPresenceMinimumStops(t *testing.T) {
	a := touchIDApproval()
	a.Assurance = "session"
	cfg := config.Gate{MinAssurance: map[string]string{"escalation": config.AssurancePresence}}
	err := gate.Check(approved(), a, now, cfg, t.TempDir())
	e := wantCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "below the minimum") {
		t.Errorf("message %q does not say the touchid approval's assurance is below the minimum", e.Message)
	}
}

// The touchid approver carries exactly two assurances: presence from key B and
// session from key P. "identity" outranks session in the gate table, but no
// Touch ID key can produce it, so a plan claiming it is refused rather than
// trusted for its rank.
func TestTouchIDIdentityAssuranceRefused(t *testing.T) {
	a := touchIDApproval()
	a.Assurance = "identity"
	err := gate.Check(approved(), a, now, config.Gate{}, t.TempDir())
	e := wantCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "identity") {
		t.Errorf("message %q does not name the refused assurance", e.Message)
	}
	if !strings.Contains(e.Message, "presence") || !strings.Contains(e.Message, "session") {
		t.Errorf("message %q does not name the two assurances a Touch ID approval carries", e.Message)
	}
}

// Approver names compare exactly: a lookalike is another approver, not this one.
// The exact name with an assurance no Touch ID key produces is refused too.
func TestLookalikeApproverNamesRefused(t *testing.T) {
	for _, name := range []string{"touchidx", "Touchid", "touchid "} {
		a := touchIDApproval()
		a.Approver = name
		err := gate.Check(approved(), a, now, config.Gate{}, t.TempDir())
		_ = wantCode(t, err, tkerr.ApprovalDenied)
	}
	a := touchIDApproval()
	a.Assurance = "identity"
	err := gate.Check(approved(), a, now, config.Gate{}, t.TempDir())
	_ = wantCode(t, err, tkerr.ApprovalDenied)
}

// R7: the password-as-presence flag is meaningful only on a touchid approval
// at presence assurance. Any other approval that reports it is refused before
// the assurance is compared.
func TestGateRefusesMisplacedPasswordAsPresence(t *testing.T) {
	for name, a := range map[string]plan.Approval{
		"signature approver": {Approver: "signature", Principal: "owner@example.com",
			Assurance: "presence", PasswordAsPresence: true},
		"touchid session": {Approver: "touchid", Principal: "touchid:0123456789abcdef",
			Assurance: "session", PasswordAsPresence: true},
	} {
		t.Run(name, func(t *testing.T) {
			err := gate.Check(approved(), a, now, config.Gate{}, t.TempDir())
			e := wantCode(t, err, tkerr.ApprovalDenied)
			if !strings.Contains(e.Message, "password-as-presence") {
				t.Errorf("message %q does not name password-as-presence", e.Message)
			}
		})
	}
}

// A presence minimum refuses a key-P approval that carries session assurance.
// The contrast, a flagged presence approval, is the one only the new code
// accepts, so this test fails before the flag exists.
func TestGateTouchIDSessionRefusedOnPresenceTier(t *testing.T) {
	cfg := config.Gate{MinAssurance: map[string]string{"escalation": config.AssurancePresence}}
	a := touchIDApproval()
	a.Assurance = "session"
	err := gate.Check(approved(), a, now, cfg, t.TempDir())
	e := wantCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "below the minimum") {
		t.Errorf("message %q does not say the approval's assurance is below the minimum", e.Message)
	}
	a.Assurance = "presence"
	a.PasswordAsPresence = true
	if err := gate.Check(approved(), a, now, cfg, t.TempDir()); err != nil {
		t.Errorf("Check with password-as-presence = %v, want nil", err)
	}
}

// R7: a key-P approval that the helper's opt-in let through arrives as presence
// assurance with the flag, and it satisfies a presence tier.
func TestGateTouchIDPasswordAsPresenceAcceptedOnPresenceTier(t *testing.T) {
	a := touchIDApproval()
	a.PasswordAsPresence = true
	cfg := config.Gate{MinAssurance: map[string]string{"escalation": config.AssurancePresence}}
	if err := gate.Check(approved(), a, now, cfg, t.TempDir()); err != nil {
		t.Fatalf("Check = %v, want nil", err)
	}
}

// CheckPlan is the part of Check that needs no approval: the touchid route asks
// it before the helper is asked, so the first refusal is the kill switch.
func TestCheckPlanStopsOnTheKillSwitch(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(gate.KillSwitchPath(dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := gate.CheckPlan(approved(), now, dir)
	e := wantCode(t, err, tkerr.KillSwitch)
	if !strings.Contains(e.Message, gate.KillSwitchPath(dir)) {
		t.Errorf("message %q does not name the kill switch marker", e.Message)
	}
}

func TestCheckPlanStopsAnExpiredPlan(t *testing.T) {
	p := approved()
	p.Expires = now.Add(-time.Second)
	err := gate.CheckPlan(p, now, t.TempDir())
	_ = wantCode(t, err, tkerr.PlanExpired)
	p.Expires = now
	err = gate.CheckPlan(p, now, t.TempDir())
	_ = wantCode(t, err, tkerr.PlanExpired)
}

// A live plan with no approval passes CheckPlan, and the same plan still stops
// in Check: CheckPlan must never stand in for Check before a write.
func TestCheckPlanPassesALivePlanWithoutAnApproval(t *testing.T) {
	dir := t.TempDir()
	if err := gate.CheckPlan(approved(), now, dir); err != nil {
		t.Fatalf("CheckPlan = %v, want nil", err)
	}
	err := gate.Check(approved(), plan.Approval{}, now, config.Gate{}, dir)
	_ = wantCode(t, err, tkerr.SignatureRequired)
}

func TestCheckPlanFailsClosedWithoutAStateDirectory(t *testing.T) {
	err := gate.CheckPlan(approved(), now, "")
	_ = wantCode(t, err, tkerr.KillSwitch)
}

// Check runs CheckPlan first and returns its refusal unchanged, so a plan that
// fails both the kill switch and the expiry reports the same code and message
// from either, and an expired plan reports the expiry from either.
func TestCheckAndCheckPlanReportTheSameRefusal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(gate.KillSwitchPath(dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := approved()
	p.Expires = now.Add(-time.Second)
	fromCheck := wantCode(t, gate.Check(p, approval(), now, config.Gate{}, dir), tkerr.KillSwitch)
	fromPlan := wantCode(t, gate.CheckPlan(p, now, dir), tkerr.KillSwitch)
	if fromCheck.Message != fromPlan.Message || fromCheck.Hint != fromPlan.Hint {
		t.Errorf("Check says %q (%q), CheckPlan says %q (%q)", fromCheck.Message, fromCheck.Hint, fromPlan.Message, fromPlan.Hint)
	}
	noMarker := t.TempDir()
	fromCheck = wantCode(t, gate.Check(p, approval(), now, config.Gate{}, noMarker), tkerr.PlanExpired)
	fromPlan = wantCode(t, gate.CheckPlan(p, now, noMarker), tkerr.PlanExpired)
	if fromCheck.Message != fromPlan.Message || fromCheck.Hint != fromPlan.Hint {
		t.Errorf("Check says %q (%q), CheckPlan says %q (%q)", fromCheck.Message, fromCheck.Hint, fromPlan.Message, fromPlan.Hint)
	}
}

// CheckApproval is the part of Check that needs the approval and nothing else. The
// touchid route asks it after the helper has written, when a kill switch or an
// expiry that arrived during the approval can no longer stop the write: an expired
// plan with a good approval passes it, and the same plan still stops in Check.
func TestCheckApprovalIgnoresTheExpiry(t *testing.T) {
	p := approved()
	p.Expires = now.Add(-time.Second)
	if err := gate.CheckApproval(p, touchIDApproval(), config.Gate{}); err != nil {
		t.Fatalf("CheckApproval = %v, want nil: the plan's expiry is CheckPlan's to judge", err)
	}
	_ = wantCode(t, gate.Check(p, touchIDApproval(), now, config.Gate{}, t.TempDir()), tkerr.PlanExpired)
}

// CheckApproval keeps every refusal Check makes about the approval, with the same
// code and the same words, so the touchid route loses no check by asking it.
func TestCheckApprovalRefusesWhatCheckRefusesAboutTheApproval(t *testing.T) {
	presence := config.Gate{MinAssurance: map[string]string{"escalation": config.AssurancePresence}}
	session := touchIDApproval()
	session.Assurance = "session"
	flagged := approval()
	flagged.PasswordAsPresence = true
	unknown := approval()
	unknown.Approver = "dialog"
	identity := touchIDApproval()
	identity.Assurance = "identity"
	for _, c := range []struct {
		name string
		a    plan.Approval
		cfg  config.Gate
		want tkerr.Code
	}{
		{"no approval", plan.Approval{}, config.Gate{}, tkerr.SignatureRequired},
		{"an approver the gate does not accept", unknown, config.Gate{}, tkerr.ApprovalDenied},
		{"an assurance below the tier's minimum", session, presence, tkerr.ApprovalDenied},
		{"an assurance no touchid key carries", identity, config.Gate{}, tkerr.ApprovalDenied},
		{"password-as-presence on a signature approval", flagged, config.Gate{}, tkerr.ApprovalDenied},
	} {
		t.Run(c.name, func(t *testing.T) {
			fromApproval := wantCode(t, gate.CheckApproval(approved(), c.a, c.cfg), c.want)
			fromCheck := wantCode(t, gate.Check(approved(), c.a, now, c.cfg, t.TempDir()), c.want)
			if fromApproval.Message != fromCheck.Message || fromApproval.Hint != fromCheck.Hint {
				t.Errorf("CheckApproval says %q (%q), Check says %q (%q)", fromApproval.Message, fromApproval.Hint, fromCheck.Message, fromCheck.Hint)
			}
		})
	}
	if err := gate.CheckApproval(approved(), session, config.Gate{}); err != nil {
		t.Errorf("CheckApproval with a session approval at the default minimum = %v, want nil", err)
	}
}
