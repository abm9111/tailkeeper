package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/abm9111/tailkeeper/internal/safefile"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// Store holds plans as files in one directory: <id>.json, mode 0600 in a
// directory of mode 0700 (design §9.6). Now is the clock expiry is judged by; nil
// means time.Now.
type Store struct {
	Dir string
	Now func() time.Time
}

func (s Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Dir is the plans directory a configuration names: gate.plansDir when it is set,
// otherwise plans/ under the state directory. Every surface resolves it here, so a
// plan made by a tool is found by the command that signs and applies it.
func Dir(configured, stateDir string) string {
	if configured != "" {
		return configured
	}
	return filepath.Join(stateDir, "plans")
}

// Save writes p as canonical JSON under its ID. The directory is created 0700 and
// the file 0600, and an existing file is never replaced: a plan is written once,
// sealed, and a second plan cannot take its ID.
func (s Store) Save(p Plan) error {
	if !idPattern.MatchString(p.ID) {
		return invalidID(p.ID)
	}
	if p.Approval != nil || len(p.Results) > 0 {
		return tkerr.New(tkerr.PlanInvalid, "the plan carries an approval or a result, which are written beside it",
			"save the sealed plan; approve it, or record its result, with the store's own method")
	}
	if p.Digest == "" {
		return tkerr.New(tkerr.PlanInvalid, "the plan has no digest", "seal the plan with plan.Seal before saving it")
	}
	want, err := Digest(p)
	if err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the plan cannot be encoded as canonical JSON", "")
	}
	if want != p.Digest {
		return tkerr.New(tkerr.PlanInvalid, "the plan digest does not match its contents", "seal the plan again with plan.Seal")
	}
	data, err := Canonical(p)
	if err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the plan cannot be encoded as canonical JSON", "")
	}
	if err := s.prepareDir(); err != nil {
		return err
	}
	s.sweep()
	if n := s.pendingFor(p.Requester.Kind, p.Requester.Client); n >= MaxPendingPerRequester {
		return tkerr.New(tkerr.WriteLimitExceeded,
			fmt.Sprintf("%s/%s has %d plans waiting for approval, the most tailkeeper keeps", p.Requester.Kind, p.Requester.Client, n),
			"sign and apply them, or run `tailkeeper plan prune`, then make this plan again")
	}
	return safefile.WritePrivate(s.path(p.ID), data, nil)
}

// SaveOnce writes p unless a plan with its ID is already there. Two identical calls
// that race get one plan: the second gets the file the first wrote, with existing
// true, instead of an error. The file is never replaced, so the plan the approver
// will sign is the plan the first call sealed.
func (s Store) SaveOnce(p Plan) (Plan, bool, error) {
	if err := s.Save(p); err != nil {
		if s.Exists(p.ID) {
			if existing, loadErr := s.Load(p.ID); loadErr == nil {
				return existing, true, nil
			}
		}
		return Plan{}, false, err
	}
	return p, false, nil
}

// MaxPendingPerRequester is the most unexpired, unapproved plans one requester
// may have at once (design §19: write_limit_exceeded). A plan flood must not fill
// the disk or bury the owner's approval queue.
const MaxPendingPerRequester = 50

// pendingFor counts the plans kind/client has waiting for approval: not expired,
// not run, not denied and not signed. A plan that cannot be read is not counted; Save
// reports it when it is the plan being written.
func (s Store) pendingFor(kind, client string) int {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return 0
	}
	now := s.now()
	n := 0
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !idPattern.MatchString(id) {
			continue
		}
		p, err := s.loadFile(id)
		if err != nil || p.Requester.Kind != kind || p.Requester.Client != client {
			continue
		}
		if !p.Expires.IsZero() && !now.Before(p.Expires) {
			continue
		}
		if s.Used(id) || s.Denied(id) || fileExists(s.SignedPath(id)) {
			continue
		}
		n++
	}
	return n
}

// sweep removes every plan past its expiry with its sidecars, so the plans
// directory holds only plans an owner can still approve or read. A file it cannot
// read or remove is left for the next sweep: one damaged file must not stop plans
// from being made.
func (s Store) sweep() {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	now := s.now()
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !idPattern.MatchString(id) {
			continue
		}
		p, err := s.loadFile(id)
		if err != nil || p.Expires.IsZero() || now.Before(p.Expires) {
			continue
		}
		_ = s.remove(id)
	}
}

// remove deletes a plan and every file written beside it. A file that is not there
// is not an error.
func (s Store) remove(id string) error {
	paths := []string{s.path(id)}
	for _, suffix := range []string{".json.sig", ".used", ".intent", ".ran", ".result.json", ".denied"} {
		paths = append(paths, filepath.Join(s.Dir, id+suffix))
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return tkerr.Wrap(tkerr.Internal, err, "cannot remove the plan file "+path, "")
		}
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// PruneResult counts what Prune removed.
type PruneResult struct {
	Plans int
}

// Prune removes the plans that expired before cutoff, with their sidecars. A plan
// is kept past its expiry so its result can be read; the command line's window
// decides for how long.
func (s Store) Prune(cutoff time.Time) (PruneResult, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return PruneResult{}, nil
		}
		return PruneResult{}, tkerr.Wrap(tkerr.Internal, err, "cannot list the plans directory", "")
	}
	var out PruneResult
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !idPattern.MatchString(id) {
			continue
		}
		p, err := s.loadFile(id)
		if err != nil || p.Expires.IsZero() || !p.Expires.Before(cutoff) {
			continue
		}
		if err := s.remove(id); err != nil {
			return out, err
		}
		out.Plans++
	}
	return out, nil
}

// Load reads the plan with this ID. It refuses an ID of another shape, a file
// that is not the canonical encoding of its plan or whose digest does not match
// it, and a plan past its expiry.
func (s Store) Load(id string) (Plan, error) {
	if !idPattern.MatchString(id) {
		return Plan{}, invalidID(id)
	}
	p, err := s.loadFile(id)
	if err != nil {
		return Plan{}, err
	}
	if !p.Expires.IsZero() && s.now().After(p.Expires) {
		return Plan{}, tkerr.New(tkerr.PlanExpired, fmt.Sprintf("plan %s expired at %s", id, p.Expires.UTC().Format(time.RFC3339)), "make a new plan from the current state")
	}
	return p, nil
}

// loadFile reads and checks the plan file with this ID without judging its
// expiry: Load applies the clock, and the sweep and Prune need to read a plan that
// has expired to find out that it has.
func (s Store) loadFile(id string) (Plan, error) {
	if !idPattern.MatchString(id) {
		return Plan{}, invalidID(id)
	}
	data, err := safefile.ReadPrivate(s.path(id))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Plan{}, tkerr.New(tkerr.PlanInvalid, "there is no plan with ID "+id, "list the plans, or make a new plan")
		}
		return Plan{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return Plan{}, tkerr.Wrap(tkerr.PlanInvalid, err, "the plan file is not a plan", "make a new plan")
	}
	if err := endsAtEOF(dec); err != nil {
		return Plan{}, tkerr.Wrap(tkerr.PlanInvalid, err, "the plan file holds more than one JSON value", "make a new plan")
	}
	if p.ID != id {
		return Plan{}, tkerr.New(tkerr.PlanInvalid, "the plan file's ID does not match its name",
			"make a new plan; the file at "+id+".json names another plan")
	}
	if p.Version != Version {
		return Plan{}, tkerr.New(tkerr.PlanInvalid,
			fmt.Sprintf("the plan file's version is %d, want %d", p.Version, Version),
			"make a new plan with this tailkeeper")
	}
	if p.Approval != nil || len(p.Results) > 0 {
		return Plan{}, tkerr.New(tkerr.PlanInvalid, "the plan file carries an approval or a result, which are written beside it",
			"make a new plan; an approval is the signature file, and a result is the result file")
	}
	if err := checkSealed(p, data); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// State is a plan's state as the files beside it report it: its last result, the
// denied marker, the used marker, expiry, or pending. Plan is the loaded plan only
// while the state is pending, because that is the one state in which a caller reads it.
type State struct {
	Status string
	Plan   Plan
}

// State reads a plan's state from the files beside it, never from the plan file's
// approval: a persisted result wins, then the denied marker, then the used marker,
// then expiry.
func (s Store) State(id string) (State, error) {
	if results, err := s.LoadResult(id); err == nil {
		if len(results) > 0 {
			return State{Status: NormaliseStatus(results[len(results)-1].Status)}, nil
		}
	} else if e, ok := tkerr.As(err); !ok || e.Code != tkerr.PlanInvalid {
		return State{}, err
	}
	if s.Denied(id) {
		return State{Status: StatusDenied}, nil
	}
	if s.Used(id) {
		return State{Status: StatusUsed}, nil
	}
	p, err := s.Load(id)
	if err != nil {
		if e, ok := tkerr.As(err); ok && e.Code == tkerr.PlanExpired {
			return State{Status: StatusExpired}, nil
		}
		return State{}, err
	}
	return State{Status: StatusPending, Plan: p}, nil
}

// checkSealed refuses bytes that are not exactly the canonical encoding of the plan
// they decode to, and a plan whose digest does not match its contents: what a
// caller reads is what the approver signed.
func checkSealed(p Plan, data []byte) error {
	canonical, err := Canonical(p)
	if err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the plan cannot be encoded as canonical JSON", "make a new plan")
	}
	if !bytes.Equal(canonical, data) {
		return tkerr.New(tkerr.PlanInvalid, "the plan file is not in canonical form", "make a new plan")
	}
	want, err := Digest(p)
	if err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the plan cannot be encoded as canonical JSON", "make a new plan")
	}
	if p.Digest == "" || want != p.Digest {
		return tkerr.New(tkerr.PlanInvalid, "the plan digest does not match its contents", "make a new plan")
	}
	return nil
}

// SaveResult writes the results a plan's steps produced beside the plan, as
// canonical JSON in a private file. A result is written after the plan is sealed,
// so it never enters the plan file or its digest. The file is replaced atomically:
// a plan can be run once, and a later write may record what happened after a lost
// answer.
func (s Store) SaveResult(id string, results []Result) error {
	if !idPattern.MatchString(id) {
		return invalidID(id)
	}
	data, err := Canonical(results)
	if err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the results cannot be encoded as canonical JSON", "")
	}
	if err := s.prepareDir(); err != nil {
		return err
	}
	return replacePrivate(s.resultPath(id), data)
}

// LoadResult reads the results saved beside a plan. A file that is not the
// canonical encoding of a result list is refused rather than guessed at.
func (s Store) LoadResult(id string) ([]Result, error) {
	if !idPattern.MatchString(id) {
		return nil, invalidID(id)
	}
	data, err := safefile.ReadPrivate(s.resultPath(id))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, tkerr.New(tkerr.PlanInvalid, "plan "+id+" has no result", "run the plan before reading its result")
		}
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var results []Result
	if err := dec.Decode(&results); err != nil {
		return nil, tkerr.Wrap(tkerr.PlanInvalid, err, "the result file is not a result list", "")
	}
	if err := endsAtEOF(dec); err != nil {
		return nil, tkerr.Wrap(tkerr.PlanInvalid, err, "the result file holds more than one JSON value", "")
	}
	canonical, err := Canonical(results)
	if err != nil {
		return nil, tkerr.Wrap(tkerr.PlanInvalid, err, "the results cannot be encoded as canonical JSON", "")
	}
	if !bytes.Equal(canonical, data) {
		return nil, tkerr.New(tkerr.PlanInvalid, "the result file is not in canonical form", "")
	}
	return results, nil
}

// IntentRecord is what the parent's intent marker carries: where the parent's
// write_intent line sits in the audit log. The child looks that line up, and
// refuses to write unless it holds the plan's ID and digest (design §14).
type IntentRecord struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// MarkIntent writes the marker that says the parent recorded a write-ahead intent
// for this plan, naming the audit line it wrote. A marker that is already present
// is kept, not replaced: the first intent recorded is the one the child checks, and
// the marker never names a line a later caller wrote. The child refuses to run
// without a marker that names a matching line.
func (s Store) MarkIntent(id string, rec IntentRecord) error {
	if !idPattern.MatchString(id) {
		return invalidID(id)
	}
	if rec.Seq == 0 || rec.Hash == "" {
		return tkerr.New(tkerr.PlanInvalid, "the intent marker names no audit line", "record the intent before the plan runs")
	}
	data, err := Canonical(rec)
	if err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the intent marker cannot be encoded", "")
	}
	if err := s.prepareDir(); err != nil {
		return err
	}
	marker := filepath.Join(s.Dir, id+".intent")
	err = safefile.WritePrivate(marker, append(data, '\n'), nil)
	if err == nil {
		return nil
	}
	if _, statErr := os.Lstat(marker); statErr == nil {
		return nil
	}
	return err
}

// Intent returns the audit position the parent's intent marker names. A malformed
// ID, an absent marker or a marker that is not an IntentRecord is false.
func (s Store) Intent(id string) (IntentRecord, bool) {
	if !idPattern.MatchString(id) {
		return IntentRecord{}, false
	}
	data, err := safefile.ReadPrivate(filepath.Join(s.Dir, id+".intent"))
	if err != nil {
		return IntentRecord{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rec IntentRecord
	if err := dec.Decode(&rec); err != nil || rec.Seq == 0 || rec.Hash == "" {
		return IntentRecord{}, false
	}
	return rec, true
}

// ClaimRun takes the plan's run marker with O_EXCL, so exactly one child sends the
// plan's requests. A second child is refused with plan_used.
func (s Store) ClaimRun(id string) error {
	if !idPattern.MatchString(id) {
		return invalidID(id)
	}
	if err := s.prepareDir(); err != nil {
		return err
	}
	path := filepath.Join(s.Dir, id+".ran")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: path is built from a validated plan ID in the private plans directory
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return used(id)
		}
		return tkerr.Wrap(tkerr.Internal, err, "cannot take the plan's run marker", "")
	}
	if _, err := f.Write([]byte("ran\n")); err != nil {
		_ = f.Close()
		return tkerr.Wrap(tkerr.Internal, err, "cannot write the plan's run marker", "")
	}
	if err := f.Close(); err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "cannot close the plan's run marker", "")
	}
	return nil
}

// SaveSignature writes a plan's signature beside it, replacing any earlier file:
// the owner may have signed with the wrong key, and a rejected signature must not
// block a good one. The write is a temporary file renamed in the private plans
// directory. An existing symbolic link is refused, so a replacement cannot be
// pointed somewhere else.
func (s Store) SaveSignature(id string, sig []byte) error {
	if !idPattern.MatchString(id) {
		return invalidID(id)
	}
	if len(sig) == 0 {
		return tkerr.New(tkerr.PlanInvalid, "the signature is empty", "sign the plan again")
	}
	if err := s.prepareDir(); err != nil {
		return err
	}
	path := s.SignedPath(id)
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode()&os.ModeSymlink != 0:
		return tkerr.New(tkerr.ConfigUnsafe, "the signature path is a symbolic link: "+path,
			"remove the link, then sign the plan again")
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return tkerr.Wrap(tkerr.Internal, err, "cannot inspect the signature path", "")
	}
	return replacePrivate(path, sig)
}

func (s Store) resultPath(id string) string { return filepath.Join(s.Dir, id+".result.json") }

// replacePrivate writes data over path in one step where the platform allows it,
// keeping the file private. It is used only for a file this package made.
func replacePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".plan-*")
	if err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "cannot create a temporary plan file", "")
	}
	temp := f.Name()
	defer func() { _ = os.Remove(temp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return tkerr.Wrap(tkerr.Internal, err, "cannot set the plan file's mode", "")
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return tkerr.Wrap(tkerr.Internal, err, "cannot write the plan file", "")
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return tkerr.Wrap(tkerr.Internal, err, "cannot sync the plan file", "")
	}
	if err := f.Close(); err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "cannot close the plan file", "")
	}
	if err := os.Rename(temp, path); err == nil {
		return nil
	}
	// Windows refuses a rename over an existing file. Removing first is not atomic
	// there, but a plan file is read again by Load, which refuses a missing one.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return tkerr.Wrap(tkerr.Internal, err, "cannot replace the plan file", "")
	}
	if err := os.Rename(temp, path); err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "cannot replace the plan file", "")
	}
	return nil
}

// Exists reports whether a plan file with this ID is present. A malformed ID
// names no path and so no plan.
func (s Store) Exists(id string) bool {
	if !idPattern.MatchString(id) {
		return false
	}
	_, err := os.Lstat(s.path(id))
	return err == nil
}

// Used reports whether the plan has already run. A malformed ID names no marker
// and so no used plan.
func (s Store) Used(id string) bool {
	if !idPattern.MatchString(id) {
		return false
	}
	_, err := os.Lstat(filepath.Join(s.Dir, id+".used"))
	return err == nil
}

// SignedPath returns the file a plan's signature is read from, or "" for an ID of
// the wrong shape, which could otherwise name a path outside the plans
// directory.
func (s Store) SignedPath(id string) string {
	if !idPattern.MatchString(id) {
		return ""
	}
	return filepath.Join(s.Dir, id+".json.sig")
}

// MarkUsed records that the plan has run. The marker is created exclusively, so a
// second attempt is refused with plan_used: a plan is single-use.
func (s Store) MarkUsed(id string) error {
	if !idPattern.MatchString(id) {
		return invalidID(id)
	}
	if err := s.prepareDir(); err != nil {
		return err
	}
	marker := filepath.Join(s.Dir, id+".used")
	if _, err := os.Lstat(marker); err == nil {
		return used(id)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return tkerr.Wrap(tkerr.Internal, err, "cannot inspect the plan marker", "")
	}
	err := safefile.WritePrivate(marker, []byte("used\n"), nil)
	if err == nil {
		return nil
	}
	// A concurrent caller may have created the marker between the check and the
	// write; the non-overwriting publish refuses the second one, and this is what
	// that refusal means.
	if _, statErr := os.Lstat(marker); statErr == nil {
		return used(id)
	}
	return err
}

// ReleaseUsed removes the used marker of a plan that was claimed but never
// recorded an intent. A marker that is already gone is not an error: the caller is
// undoing a claim it may share with a concurrent apply that failed the same way.
func (s Store) ReleaseUsed(id string) error {
	if !idPattern.MatchString(id) {
		return invalidID(id)
	}
	if err := os.Remove(filepath.Join(s.Dir, id+".used")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return tkerr.Wrap(tkerr.Internal, err, "cannot release the plan's used marker", "")
	}
	return nil
}

// MarkDenied records that a person denied the plan (ruling C14, design §8.1): a deny is
// final, so the marker is a private file in the plans directory that stays until
// remove takes the plan's files away, and a restarted process still finds it. A marker
// that is already there is not an error. A malformed ID names no path and is
// plan_invalid.
func (s Store) MarkDenied(id string) error {
	if !idPattern.MatchString(id) {
		return invalidID(id)
	}
	if err := s.prepareDir(); err != nil {
		return err
	}
	marker := filepath.Join(s.Dir, id+".denied")
	err := safefile.WritePrivate(marker, []byte("denied\n"), nil)
	if err == nil {
		return nil
	}
	if _, statErr := os.Lstat(marker); statErr == nil {
		return nil
	}
	return err
}

// Denied reports whether a person denied the plan. A malformed ID names no marker and
// so no denied plan.
func (s Store) Denied(id string) bool {
	if !idPattern.MatchString(id) {
		return false
	}
	_, err := os.Lstat(filepath.Join(s.Dir, id+".denied"))
	return err == nil
}

func (s Store) path(id string) string { return filepath.Join(s.Dir, id+".json") }

// prepareDir creates the plans directory and refuses one that other users can
// reach: a plan holds personal data (design §9.6).
func (s Store) prepareDir() error {
	if s.Dir == "" {
		return tkerr.New(tkerr.PlanInvalid, "the plan store has no directory", "configure the state directory")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "cannot create the plans directory", "")
	}
	fi, err := os.Stat(s.Dir)
	if err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "cannot inspect the plans directory", "")
	}
	if !fi.IsDir() {
		return tkerr.New(tkerr.ConfigUnsafe, "the plans path is not a directory", "name a directory for the plans")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return tkerr.New(tkerr.ConfigUnsafe, "the plans directory is accessible to other users", "run chmod 700 on the plans directory")
	}
	return nil
}

func endsAtEOF(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("a second JSON value follows the plan")
	}
	return err
}

func invalidID(id string) error {
	return tkerr.New(tkerr.PlanInvalid, fmt.Sprintf("the plan ID %q is not 12 lowercase hexadecimal digits", id), "use the ID from the tool result, or make a new plan")
}

func used(id string) error {
	return tkerr.New(tkerr.PlanUsed, "plan "+id+" has already been used", "a plan runs once; make a new plan for another change")
}
