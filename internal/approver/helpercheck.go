package approver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	posixpath "path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// CodesignPath is the system code-signing tool the helper check runs (R8). It
// is absolute, so nothing on PATH decides which binary verifies the helper.
const CodesignPath = "/usr/bin/codesign"

// helperCheckHint explains a refused helper in the terms a user can act on.
const helperCheckHint = "reinstall tailkeeper from the signed release, then approve the plan again"

// Expect is what a running helper must prove before Go hands it a socket (R8):
// the designated requirement its signature must satisfy. The runtime flag is
// required by default; AllowUnhardened is the explicit exception, so a caller
// that forgets the field asks for the hardened runtime rather than skipping it
// (M-1).
type Expect struct {
	Requirement     string // a full designated requirement
	AllowUnhardened bool   // true accepts a helper without the hardened runtime
}

// Runner runs one command at an absolute path with an empty environment,
// returning its two output streams and exit code. A command that could not
// start returns the start error; a command that ran and exited non-zero
// returns its exit code with a nil error.
type Runner func(ctx context.Context, path string, args []string) (stdout, stderr []byte, exitCode int, err error)

var (
	// teamIDPattern is the only shape of Team ID the requirement builder accepts.
	teamIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	// identifierPattern is the only shape of bundle identifier it accepts.
	identifierPattern = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9-]+)+$`)
)

// HelperRequirement returns the full Developer ID designated requirement for
// the helper signed by teamID with identifier (R8). The Team ID and the
// identifier are validated before they are quoted, so no other signer's
// requirement can be spliced into this one.
func HelperRequirement(teamID, identifier string) (string, error) {
	if !teamIDPattern.MatchString(teamID) {
		return "", tkerr.New(tkerr.ConfigInvalid,
			"the Touch ID helper's Team ID "+strconv.Quote(teamID)+" is not ten upper-case letters or digits",
			"read the Team ID from the signed helper and run the Touch ID setup again")
	}
	if !identifierPattern.MatchString(identifier) {
		return "", tkerr.New(tkerr.ConfigInvalid,
			"the Touch ID helper's identifier "+strconv.Quote(identifier)+" is not a lower-case bundle identifier",
			"read the bundle identifier from the signed helper and run the Touch ID setup again")
	}
	return `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "` + teamID + `" and identifier "` + identifier + `"`, nil
}

// KeySetHash pins a helper's public keys: the sorted "<class>:<hex x963>"
// lines, joined with a newline and hashed with SHA-256 (R8). Sorting makes the
// pin independent of the order the helper reports its keys in.
func KeySetHash(keys []PinnedKey) string {
	lines := make([]string, len(keys))
	for i, key := range keys {
		lines[i] = string(key.Class) + ":" + hex.EncodeToString(key.X963)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// CheckKeys compares a helper's keys with the hash pinned at setup (R8). It
// refuses a helper that reported no keys and an empty pin, and compares the
// whole hash in constant time.
func CheckKeys(keys []PinnedKey, pinned string) error {
	if len(keys) == 0 {
		return tkerr.New(tkerr.ConfigInvalid, "the Touch ID helper reported no keys",
			"run the Touch ID setup again")
	}
	if pinned == "" {
		return tkerr.New(tkerr.ConfigInvalid, "no Touch ID helper key hash is pinned",
			"run the Touch ID setup again")
	}
	got := KeySetHash(keys)
	if subtle.ConstantTimeCompare([]byte(got), []byte(pinned)) != 1 {
		return tkerr.New(tkerr.ApprovalDenied,
			"the Touch ID helper's public keys are not the keys pinned at setup",
			"run the Touch ID setup again")
	}
	return nil
}

// checkHelper runs the two codesign checks on a running helper's pid with a
// Runner, so every system's tests can drive the decisions without running
// codesign. CheckHelper selects it on macOS.
func checkHelper(ctx context.Context, pid int, want Expect, run Runner) error {
	if pid <= 1 {
		return tkerr.New(tkerr.ApprovalDenied, "the Touch ID helper's process ID is not a process tailkeeper started",
			"start the helper from tailkeeper and try again")
	}
	target := strconv.Itoa(pid)
	return checkTarget(ctx, []string{"--verify", "-R=" + want.Requirement, target}, []string{"-d", "--verbose=2", target}, want, run)
}

// checkBundle runs the same two checks on the helper app on disk, without running
// it (doctor and setup): the signature is verified strictly, so a file added to
// or changed inside the bundle after it was signed fails, and the hardened
// runtime is required unless want allows otherwise. The path must be absolute
// and must not begin with a dash, so codesign cannot read it as an option.
func checkBundle(ctx context.Context, path string, want Expect, run Runner) error {
	if err := checkBundlePath(path); err != nil {
		return err
	}
	return checkTarget(ctx, []string{"--verify", "--strict", "-R=" + want.Requirement, path}, []string{"-d", "--verbose=2", path}, want, run)
}

// checkTarget runs codesign's verify and then its flags read, each with the
// arguments the caller built for its target (a pid or a path), and applies the
// hardened-runtime rule of want. Both checks must pass; the flags of a target
// whose signature failed are never read.
func checkTarget(ctx context.Context, verifyArgs, flagsArgs []string, want Expect, run Runner) error {
	_, _, exitCode, err := run(ctx, CodesignPath, verifyArgs)
	if err != nil {
		return tkerr.Wrap(tkerr.ApprovalDenied, err, "the Touch ID helper's signature cannot be checked",
			helperCheckHint)
	}
	if exitCode != 0 {
		return tkerr.New(tkerr.ApprovalDenied, "the Touch ID helper is not the signed tailkeeper helper",
			helperCheckHint)
	}
	_, stderr, exitCode, err := run(ctx, CodesignPath, flagsArgs)
	if err != nil {
		return tkerr.Wrap(tkerr.ApprovalDenied, err, "the Touch ID helper's code-signing flags cannot be read",
			helperCheckHint)
	}
	if exitCode != 0 {
		return tkerr.New(tkerr.ApprovalDenied, "the Touch ID helper's code-signing flags cannot be read",
			helperCheckHint)
	}
	hardened, parsed := hardenedFlag(stderr)
	if !parsed {
		return tkerr.New(tkerr.ApprovalDenied, "the Touch ID helper's code-signing flags cannot be read",
			helperCheckHint)
	}
	if !want.AllowUnhardened && !hardened {
		return tkerr.New(tkerr.ApprovalDenied, "the Touch ID helper does not run with the hardened runtime",
			helperCheckHint)
	}
	return nil
}

// checkBundlePath refuses a helper path codesign could misread: a relative path
// depends on the working directory, and one that begins with a dash is an option.
func checkBundlePath(path string) error {
	if strings.HasPrefix(path, "-") || !posixpath.IsAbs(path) {
		return tkerr.New(tkerr.ConfigInvalid,
			"the Touch ID helper's path "+strconv.Quote(sanitize.String(path, 200))+" is not an absolute path",
			"set the helper's path in the gate.approver configuration to an absolute path")
	}
	return nil
}

// readTeamID reads the Team ID the helper app at path was signed with: the one
// line codesign -d --verbose=4 prints that begins TeamIdentifier=, whose value
// must be ten upper-case letters or digits. A second such line is a refusal, not a
// second opinion: a directory name with a line break in it can carry a line of
// its own choosing, as for the hardened flag. The Team ID is only a first-use pin
// (setup stores it); the pid check, the key pin and the system sheet still decide.
func readTeamID(ctx context.Context, path string, run Runner) (string, error) {
	if err := checkBundlePath(path); err != nil {
		return "", err
	}
	_, stderr, exitCode, err := run(ctx, CodesignPath, []string{"-d", "--verbose=4", path})
	if err != nil {
		return "", tkerr.Wrap(tkerr.ApprovalDenied, err, "the Touch ID helper's Team ID cannot be read", helperCheckHint)
	}
	if exitCode != 0 {
		return "", tkerr.New(tkerr.ApprovalDenied, "the Touch ID helper's Team ID cannot be read", helperCheckHint)
	}
	var found []string
	for _, line := range strings.Split(string(stderr), "\n") {
		if value, ok := strings.CutPrefix(line, "TeamIdentifier="); ok {
			found = append(found, value)
		}
	}
	if len(found) != 1 || !teamIDPattern.MatchString(found[0]) {
		return "", tkerr.New(tkerr.ApprovalDenied,
			"the Touch ID helper carries no Team ID, so it is not signed with a Developer ID", helperCheckHint)
	}
	return found[0], nil
}

// hardenedFlag reads the runtime flag from the CodeDirectory line codesign -d
// writes to stderr. The line must begin with "CodeDirectory ": codesign prints
// Executable=<path> first, and a path that happens to carry the flag text must
// not be read as the flags (I-3). Exactly one line may begin that way: a path
// with a newline in it can carry a line of its own choosing, and a second
// CodeDirectory line is a refusal rather than a second opinion (N-3). parsed is
// false when the one line carries no complete flag list, which is a refusal
// rather than "not hardened": an unreadable line must not pass a binary the
// check could not inspect.
func hardenedFlag(stderr []byte) (hardened, parsed bool) {
	const prefix = "CodeDirectory "
	line, found := "", 0
	for _, candidate := range strings.Split(string(stderr), "\n") {
		if !strings.HasPrefix(candidate, prefix) {
			continue
		}
		line, found = candidate, found+1
	}
	if found != 1 {
		return false, false
	}
	at := strings.Index(line, "flags=0x")
	if at < 0 {
		return false, false
	}
	rest := line[at+len("flags=0x"):]
	open := strings.IndexByte(rest, '(')
	if open < 0 {
		return false, false
	}
	end := strings.IndexByte(rest[open+1:], ')')
	if end < 0 {
		return false, false
	}
	for _, flag := range strings.Split(rest[open+1:open+1+end], ",") {
		if flag == "runtime" {
			return true, true
		}
	}
	return false, true
}
