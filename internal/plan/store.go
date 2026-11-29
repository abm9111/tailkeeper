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
	return safefile.WritePrivate(s.path(p.ID), data, nil)
}

// Load reads the plan with this ID. It refuses an ID of another shape, a file
// that is not the canonical encoding of its plan or whose digest does not match
// it, and a plan past its expiry.
func (s Store) Load(id string) (Plan, error) {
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
	if !p.Expires.IsZero() && s.now().After(p.Expires) {
		return Plan{}, tkerr.New(tkerr.PlanExpired, fmt.Sprintf("plan %s expired at %s", id, p.Expires.UTC().Format(time.RFC3339)), "make a new plan from the current state")
	}
	return p, nil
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
// for this plan, naming the audit line it wrote. It is idempotent: a second attempt
// to start a plan that never ran may record its intent again. The child refuses to
// run without a marker that names a matching line.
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
