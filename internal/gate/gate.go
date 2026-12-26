// Package gate re-checks an approved plan immediately before it is written
// (design §4 step 5, §8.1): the kill switch, the plan's expiry, the approver and
// the assurance the approval carries. It holds no secret and calls no API, so a
// plan approved hours earlier still meets the owner's current conditions.
package gate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// rank orders the assurance levels of design §8.3, strongest first. A level
// tailkeeper does not know has the zero value and can never meet a minimum.
var rank = map[string]int{"presence": 4, "identity": 3, "session": 2, "host": 1, "automation": 0}

// KillSwitchPath is the marker whose presence stops every write for a state
// directory (design §8.1): <state>/DISABLED. Anyone who can write it can stop
// tailkeeper; only the owner removes it.
func KillSwitchPath(stateDir string) string {
	return filepath.Join(stateDir, "DISABLED")
}

// KillSwitchOn reports whether the kill switch is on for a state directory. It
// fails closed: no state directory, one that cannot be looked in, and a marker that
// is present or cannot be read are all on; only a missing marker is off. When the
// check itself fails, on is true and the error carries the kill_switch code.
func KillSwitchOn(stateDir string) (bool, error) {
	if stateDir == "" {
		return true, tkerr.New(tkerr.KillSwitch, "the gate has no state directory, so the kill switch cannot be checked; writes are stopped",
			"configure a state directory")
	}
	path := KillSwitchPath(stateDir)
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return true, tkerr.Wrap(tkerr.KillSwitch, err, "cannot read the kill switch at "+path+", so writes are stopped",
		"check the state directory's permissions, then remove "+path+" to allow writes")
}

// MinAssurance returns the weakest assurance an approval of a plan of tier may
// carry. In this slice every write tier defaults to session: there is no
// automation approver yet, so a policy allow rule approves nothing.
// gate.minAssurance may raise a tier to presence, never lower one below session
// (config refuses that at load).
func MinAssurance(cfg config.Gate, tier string) string {
	if level, ok := cfg.MinAssurance[tier]; ok && level != "" {
		return level
	}
	return config.AssuranceSession
}

// CheckPlan is the part of Check that needs no approval: the kill switch, then the
// plan's expiry, in that order and with the messages Check gives. The touchid route
// asks it before the helper is asked, because the helper's write cannot be taken
// back by the Check that follows it. It fails closed like Check: an empty state
// directory and a marker that cannot be read stop the plan. It is never a
// substitute for Check, which also requires a verified approval.
func CheckPlan(p plan.Plan, now time.Time, stateDir string) error {
	on, err := KillSwitchOn(stateDir)
	if err != nil {
		return err
	}
	if on {
		path := KillSwitchPath(stateDir)
		return tkerr.New(tkerr.KillSwitch, "the kill switch is on: "+path+" exists",
			"remove "+path+" to allow writes again")
	}
	if !now.Before(p.Expires) {
		return tkerr.New(tkerr.PlanExpired, "the plan expired at "+p.Expires.UTC().Format(time.RFC3339),
			"make a new plan from the current state")
	}
	return nil
}

// Check re-checks an approved plan before it is written. The approval is the one
// the signer verified; p's own Approval field is never consulted, so a plan file
// cannot approve itself. It fails closed: an empty state directory, a kill switch
// marker that cannot be read, and an assurance level the code does not know all
// stop the write, and every refusal is a tkerr error whose code says why. The order
// is the design's (§4 step 5): kill switch, expiry, approval present, the signature
// or touchid approver, then the assurance against the tier's minimum.
func Check(p plan.Plan, a plan.Approval, now time.Time, cfg config.Gate, stateDir string) error {
	if err := CheckPlan(p, now, stateDir); err != nil {
		return err
	}
	return CheckApproval(p, a, cfg)
}

// CheckApproval is the part of Check that needs the approval: the approver, the
// assurance and the tier's minimum, in the order and with the messages Check gives.
// It reads no clock and no kill switch. The touchid route asks it after the helper
// has written, because by then a kill switch turned on or an expiry reached during
// the approval cannot take the write back, and a result that said so would only
// strand a plan whose change landed (plan review R1-5). It is never a substitute
// for CheckPlan before a write.
func CheckApproval(p plan.Plan, a plan.Approval, cfg config.Gate) error {
	if a.Approver == "" {
		return tkerr.New(tkerr.SignatureRequired, "the plan has no verified approval",
			"approve it with `tailkeeper plan sign "+p.ID+"`")
	}
	if a.Approver != "signature" && a.Approver != "touchid" {
		return tkerr.New(tkerr.ApprovalDenied, "the plan was approved by "+a.Approver+
			", and this slice accepts only the signature and touchid approvers",
			"approve the plan with `tailkeeper plan sign "+p.ID+"` or the Touch ID helper")
	}
	// The Touch ID approver carries exactly the two assurances its two keys
	// produce (R7). The rank table accepts others, such as identity, that no key
	// in this approver can carry, so the set is checked explicitly rather than
	// ranked.
	if a.Approver == "touchid" && a.Assurance != "presence" && a.Assurance != "session" {
		return tkerr.New(tkerr.ApprovalDenied, "the touchid approval carries the assurance "+a.Assurance+
			", and a Touch ID approval carries presence or session",
			"approve the plan with key B (presence) or key P (session)")
	}
	if err := checkPasswordAsPresence(a); err != nil {
		return err
	}
	min := MinAssurance(cfg, p.EffectiveTier)
	minRank, ok := rank[min]
	if !ok {
		return tkerr.New(tkerr.ApprovalDenied, "gate.minAssurance names an assurance tailkeeper does not know, "+min,
			"set the minimum to presence or session")
	}
	approvalRank, ok := rank[a.Assurance]
	if !ok {
		return tkerr.New(tkerr.ApprovalDenied, "the approval's assurance, "+a.Assurance+", is not one tailkeeper knows",
			"approve the plan with a key whose signature carries an assurance of presence or session")
	}
	if approvalRank < minRank {
		return tkerr.New(tkerr.ApprovalDenied, "the approval's assurance, "+a.Assurance+
			", is below the minimum for "+p.EffectiveTier+": "+min,
			"approve the plan with a key whose signature carries "+min+" assurance")
	}
	// Nothing further to check: this slice accepts the signature and touchid
	// approvers, so a plan carrying the signature-required flag is honoured by the
	// approval above.
	return nil
}

// checkPasswordAsPresence refuses the R7 flag anywhere but on a touchid
// presence approval. A flag on any other approval would record a weaker
// approval as a stronger one, so it is refused rather than ignored.
func checkPasswordAsPresence(a plan.Approval) error {
	if !a.PasswordAsPresence || (a.Approver == "touchid" && a.Assurance == "presence") {
		return nil
	}
	return tkerr.New(tkerr.ApprovalDenied, "the approval reports password-as-presence, and only a touchid approval at presence assurance may",
		"approve the plan with key P only when the helper's opt-in is on, or with key B")
}
