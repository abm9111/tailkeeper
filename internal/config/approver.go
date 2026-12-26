package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

var (
	teamIDRE     = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	keySetHashRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// validate checks the block without touching the system. It checks no platform: a
// configuration kept in a shared dotfile loads on Linux and Windows, and the helper's
// launcher and tool refuse there when they are used.
func (a Approver) validate() error {
	if a.Kind != KindTouchID {
		return invalid(fmt.Sprintf("gate.approver.kind %q must be %q", a.Kind, KindTouchID))
	}
	if p := a.HelperPath; p != "" && (!isAbsolute(p) || !strings.HasSuffix(p, ".app")) {
		return invalid("gate.approver.helperPath must be an absolute path that ends in .app")
	}
	if a.TeamID != "" && !teamIDRE.MatchString(a.TeamID) {
		return invalid("gate.approver.teamId must be 10 capital letters or digits")
	}
	if a.KeySetHash != "" && !keySetHashRE.MatchString(a.KeySetHash) {
		return invalid("gate.approver.keySetHash must be sha256: followed by 64 lowercase hexadecimal digits")
	}
	if (a.TeamID == "") != (a.KeySetHash == "") {
		return invalid("gate.approver.teamId and gate.approver.keySetHash are set together or not at all")
	}
	return nil
}

// isAbsolute is true for an absolute path on this system and for a slash path that starts
// at the root, so that the helper path of a macOS configuration loads on every system.
func isAbsolute(p string) bool {
	return filepath.IsAbs(p) || strings.HasPrefix(p, "/")
}

// Path is where the helper bundle is: helperPath, else DefaultHelperPath.
func (a Approver) Path() string {
	if a.HelperPath != "" {
		return a.HelperPath
	}
	return DefaultHelperPath
}

// Pinned reports whether setup has pinned the helper: its Team ID and its key-set hash
// are both set (validate refuses one without the other).
func (a Approver) Pinned() bool {
	return a.TeamID != "" && a.KeySetHash != ""
}

// TouchID returns a copy of the approver block when the gate names the Touch ID helper.
func (g Gate) TouchID() (Approver, bool) {
	if g.Approver == nil || g.Approver.Kind != KindTouchID {
		return Approver{}, false
	}
	return *g.Approver, true
}

// WriteRoute reports whether the context can reach a write from a process on a system that
// runs the Touch ID helper (helperRuns) or does not: it has a write provider, or the gate
// names a Touch ID approver that setup has pinned and this system can run. An approver that is
// not pinned holds no keys to check an approval against, and one on a system with no helper
// could never be asked, so a plan built for either could never be approved; ApproverGap says
// which it is.
func (c Config) WriteRoute(contextName string, helperRuns bool) bool {
	ctx, ok := c.Contexts[contextName]
	if !ok {
		return false
	}
	if ctx.Credentials.Write != nil {
		return true
	}
	ap, touchID := c.Gate.TouchID()
	return touchID && helperRuns && ap.Pinned()
}

// ApproverGap says why the gate's Touch ID approver is no write route here: the helper is a
// macOS app, and an approver that setup has not pinned has no keys to check an approval
// against. It is empty when the gate names no Touch ID approver and when the approver can be
// used. The platform is named first, because setup cannot be run on a system with no helper.
func (g Gate) ApproverGap(helperRuns bool) string {
	ap, ok := g.TouchID()
	switch {
	case !ok:
		return ""
	case !helperRuns:
		return "the Touch ID helper runs on macOS only"
	case !ap.Pinned():
		return "run setup_writes on a Mac first"
	}
	return ""
}

// beforeApproverRename is nil outside tests. A test that changes the file between the
// last read of it and the rename changes it here, so that the change happens every time.
var beforeApproverRename func()

// patchOperation is one RFC 6902 operation of the patch WriteApprover applies.
type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// WriteApprover writes a as the gate.approver block of the user configuration l was loaded
// from, and leaves the rest of the file as the owner wrote it: comments stay, and the
// result is formatted, so a file that kept its own layout now has hujson's (tabs). A system
// configuration is never written: the administrator owns it. The file is read again through
// the checked reader, patched with one RFC 6902 add (hujson keeps the comments around it)
// and written only when Parse would accept the result; a refused block leaves the file
// untouched. The write goes to a temporary file in the same directory with the original
// mode, is synced and then renamed over the file. l itself is not changed: the running
// process keeps the view it loaded, and the next one reads the new block.
func WriteApprover(l *Loaded, a Approver) error {
	if l.Source != SourceUser {
		return tkerr.New(tkerr.ConfigUnsafe, "the system configuration "+l.Path+" is not changed by tailkeeper",
			"ask the administrator to add the gate.approver block to "+l.Path+" as root")
	}
	want, err := inspectPath(l.Path)
	if err != nil {
		return inspectRefused(l.Path, err)
	}
	if err := CheckOwnership(l.Path, 0, os.Getuid()); err != nil {
		return err
	}
	data, err := readChecked(l.Path, want)
	if err != nil {
		return err
	}
	// Parse hands its input to hujson.Standardize, which overwrites the comments and
	// trailing commas of the bytes it is given with spaces. Both checks parse a copy, so
	// that the bytes that are patched and written keep the owner's comments.
	if _, err := Parse(bytes.Clone(data)); err != nil {
		return err
	}
	patched, err := withApprover(data, a)
	if err != nil {
		return err
	}
	if _, err := Parse(bytes.Clone(patched)); err != nil {
		return err
	}
	return replaceFile(l.Path, patched, want)
}

// withApprover adds a to the configuration data as gate.approver, in the gate section
// when it is an object and as a new gate section otherwise (absent, or null).
func withApprover(data []byte, a Approver) ([]byte, error) {
	v, err := hujson.Parse(data)
	if err != nil {
		return nil, tkerr.Wrap(tkerr.ConfigInvalid, err, "configuration is not valid HuJSON: "+err.Error(), "")
	}
	op := patchOperation{Op: "add", Path: "/gate/approver", Value: a}
	if gate := v.Find("/gate"); gate == nil || gate.Value.Kind() != '{' {
		op = patchOperation{Op: "add", Path: "/gate", Value: map[string]Approver{"approver": a}}
	}
	patch, err := json.Marshal([]patchOperation{op})
	if err != nil {
		return nil, tkerr.Wrap(tkerr.ConfigInvalid, err, "cannot encode gate.approver: "+err.Error(), "")
	}
	if err := v.Patch(patch); err != nil {
		return nil, tkerr.Wrap(tkerr.ConfigInvalid, err, "cannot add gate.approver to the configuration: "+err.Error(), "")
	}
	v.Format()
	return v.Pack(), nil
}

// replaceFile writes data over path through a temporary file beside it, with the mode the
// inspected file had. It refuses when the file is no longer the one that was read: the
// file is looked at again just before the rename, so an edit made while the new bytes
// were being built is not overwritten. A window remains between that look and the rename
// (the system offers no compare-and-rename); an edit made inside it is lost. The window is
// a few instructions wide, the file is the owner's own, and the block is shown in it.
func replaceFile(path string, data []byte, want inspected) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return tkerr.Wrap(tkerr.ConfigUnsafe, err, "cannot create a temporary file beside "+path+": "+reasonOf(err), "")
	}
	tmp := f.Name()
	if err := fillTemp(f, data, want.fi.Mode().Perm()); err != nil {
		_ = os.Remove(tmp)
		return tkerr.Wrap(tkerr.ConfigUnsafe, err, "cannot write "+tmp+": "+reasonOf(err), "")
	}
	if beforeApproverRename != nil {
		beforeApproverRename()
	}
	again, err := inspectPath(path)
	if err != nil || !unchanged(want.fi, again.fi) {
		_ = os.Remove(tmp)
		return changedWhileChecked(path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return tkerr.Wrap(tkerr.ConfigUnsafe, err, "cannot replace "+path+": "+reasonOf(err), "")
	}
	return nil
}

// fillTemp writes data to the temporary file f, gives it mode, syncs it and closes it.
func fillTemp(f *os.File, data []byte, mode os.FileMode) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
