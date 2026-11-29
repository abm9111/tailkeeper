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

// Check re-checks an approved plan before it is written. It fails closed: a kill
// switch marker that cannot be read stops the write as a present one does, and
// every refusal is a tkerr error whose code says why. The order is the design's
// (§4 step 5): kill switch, expiry, approval present, the signature approver,
// then the assurance against the tier's minimum.
func Check(p plan.Plan, now time.Time, cfg config.Gate, stateDir string) error {
	if stateDir != "" {
		path := KillSwitchPath(stateDir)
		_, err := os.Stat(path)
		switch {
		case err == nil:
			return tkerr.New(tkerr.KillSwitch, "the kill switch is on: "+path+" exists",
				"remove "+path+" to allow writes again")
		case !errors.Is(err, fs.ErrNotExist):
			return tkerr.Wrap(tkerr.KillSwitch, err, "cannot read the kill switch at "+path+", so writes are stopped",
				"check the state directory's permissions, then remove "+path+" to allow writes")
		}
	}
	if !now.Before(p.Expires) {
		return tkerr.New(tkerr.PlanExpired, "the plan expired at "+p.Expires.UTC().Format(time.RFC3339),
			"make a new plan from the current state")
	}
	if p.Approval == nil {
		return tkerr.New(tkerr.SignatureRequired, "the plan has no approval",
			"approve it with `tailkeeper plan sign "+p.ID+"`")
	}
	if p.Approval.Approver != "signature" {
		return tkerr.New(tkerr.ApprovalDenied, "the plan was approved by "+p.Approval.Approver+
			", and this slice accepts only the signature approver",
			"approve the plan with `tailkeeper plan sign "+p.ID+"`")
	}
	min := MinAssurance(cfg, p.EffectiveTier)
	if rank[p.Approval.Assurance] < rank[min] {
		return tkerr.New(tkerr.ApprovalDenied, "the approval's assurance, "+p.Approval.Assurance+
			", is below the minimum for "+p.EffectiveTier+": "+min,
			"approve the plan with a key whose signature carries "+min+" assurance")
	}
	// The signature approver is the only approver that satisfies the
	// signature-required flag (design §9.4), and it is the only one accepted above,
	// so a plan carrying the flag is honoured once its signature is present.
	if p.RequiresSignature && p.Approval.Approver != "signature" {
		return tkerr.New(tkerr.SignatureRequired, "this plan requires a signature and no signature approved it",
			"approve it with `tailkeeper plan sign "+p.ID+"`")
	}
	return nil
}
