package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/platform"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// touchIDSupported is whether this system can run the Touch ID helper. Tests replace it.
var touchIDSupported = platform.TouchID

// approverMacOnly is the approver row's reason on a system that cannot run the helper, and
// the write credential row repeats it.
const approverMacOnly = "the Touch ID approver works on macOS only"

// approverBlock says why the Touch ID approver cannot be used on this system, in the words of
// the approver row: it is the macOS helper, and a block that setup has not pinned has no keys
// to check an approval against. It is empty when the approver can be used.
func approverBlock(ap config.Approver) string {
	switch {
	case !touchIDSupported:
		return approverMacOnly
	case !ap.Pinned():
		return "setup has not pinned the helper's Team ID and keys"
	}
	return ""
}

// bundleCheck verifies the helper app on disk without running it. Tests replace it, so
// that none of them runs codesign.
var bundleCheck = approver.CheckBundle

// optInLines is how many of the newest audit lines the opt-in row reads. The log can be
// tens of megabytes; the row never holds more than this many of its lines.
const optInLines = 200

// approverCheck reports the Touch ID helper (ruling C11): whether its bundle is where the
// configuration says, whether it still passes the Developer ID requirement, and whether
// setup pinned its keys. It never runs the helper. The helper's path and Team ID are not
// shown beyond the path of a failure: the pin is reported as pinned and nothing more.
func approverCheck(ctx context.Context, r *Report, cfg config.Gate) {
	const name = "approver"
	ap, ok := cfg.TouchID()
	switch {
	case !ok:
		r.add(name, Info, "not configured: plans are approved with an SSH signature, or not at all",
			"run setup_writes in Claude on a Mac to set up the Touch ID approver")
		return
	case !touchIDSupported:
		r.add(name, NA, approverMacOnly, "approve plans with the SSH-signature approver (gate.allowedSigners)")
		return
	}
	path := ap.Path()
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.add(name, Fail, "no helper at "+maskRow(path), "install tailkeeper from the signed release, or set gate.approver.helperPath to the helper app")
		return
	case err != nil:
		r.add(name, Fail, "cannot inspect the helper at "+maskRow(path)+": "+maskRow(err.Error()), "check the path in gate.approver.helperPath")
		return
	case !fi.IsDir():
		r.add(name, Fail, "the helper path is not a folder: "+maskRow(path), "set gate.approver.helperPath to the helper app")
		return
	}
	if !ap.Pinned() {
		r.add(name, Warn, "the helper is there, but setup has not pinned its Team ID and keys; run setup_writes", "run setup_writes in Claude")
		return
	}
	if err := bundleCheck(ctx, path, ap.TeamID); err != nil {
		e := tkerr.From(err)
		r.add(name, Fail, string(e.Code)+": "+maskRow(withoutTeamID(e.Message, ap.TeamID)), maskRow(withoutTeamID(e.Hint, ap.TeamID)))
		return
	}
	r.add(name, OK, "bundle verified; keys pinned", "")
}

// withoutTeamID replaces the Team ID in text a check returned, so that no row quotes it.
func withoutTeamID(text, teamID string) string {
	if teamID == "" {
		return text
	}
	return strings.ReplaceAll(text, teamID, "[team id]")
}

// optInCheck reports whether the last Touch ID approval counted the Mac password as
// presence (R7): the newest write_result of an approver named touchid among the last
// optInLines lines of the audit log. It says what that approval did, not what the helper's
// setting is now; the setting lives in the helper's Keychain state, which this process
// never reads.
func optInCheck(r *Report, a *app.App, cfg config.Gate) {
	const name = "approver opt-in"
	if _, ok := cfg.TouchID(); !ok {
		r.add(name, NA, "no Touch ID approver is configured", "")
		return
	}
	if a.Audit == nil {
		r.add(name, NA, "not checked: the audit log is not open", "")
		return
	}
	lines, err := audit.Tail(a.Audit.Path(), optInLines)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// The lines read before a failure are the oldest ones, so they cannot stand for
		// the last approval.
		e := tkerr.From(err)
		r.add(name, Warn, "the last approval cannot be read, so it is not known whether a password counted as presence: "+string(e.Code)+": "+maskRow(e.Message),
			"run `tailkeeper audit verify`")
		return
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i]["event"] != "write_result" || lines[i]["approver"] != config.KindTouchID {
			continue
		}
		if counted, _ := lines[i]["passwordAsPresence"].(bool); counted {
			r.add(name, Info, "password counts as presence on the last approval",
				"while it is on, anyone who knows or phishes this Mac's password can approve widening and irreversible changes; turn it off in the helper's settings")
			return
		}
		r.add(name, Info, "the last approval used a fingerprint or the session tier", "")
		return
	}
	r.add(name, Info, fmt.Sprintf("no approval yet in the last %d lines of the audit log", optInLines), "")
}
