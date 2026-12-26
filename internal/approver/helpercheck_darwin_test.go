//go:build darwin

package approver

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// probeIdentifier is the made-up bundle identifier the tests sign their built
// probe with; it is not any real signer's identity.
const probeIdentifier = "dev.example.helper"

// probe is one ad-hoc signed helperprobe process, verified by pid.
type probe struct {
	pid    int
	cdhash string
	cmd    *exec.Cmd
}

// startProbes builds testdata/helperprobe once, copies it twice, ad-hoc signs
// one copy with the hardened runtime and one without, starts both and returns
// them. Both processes are killed when the test ends.
func startProbes(t *testing.T) (hardened, unhardened *probe) {
	t.Helper()
	if _, err := os.Stat(CodesignPath); err != nil {
		t.Skipf("skipping: %s is not installed: %v", CodesignPath, err)
	}
	dir := t.TempDir()
	built := filepath.Join(dir, "helperprobe")
	build := exec.Command("go", "build", "-o", built, "./testdata/helperprobe")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helperprobe: %v\n%s", err, out)
	}
	hardenedPath := filepath.Join(dir, "helper-hardened")
	unhardenedPath := filepath.Join(dir, "helper-unhardened")
	copyFile(t, built, hardenedPath)
	copyFile(t, built, unhardenedPath)
	signProbe(t, hardenedPath, true)
	signProbe(t, unhardenedPath, false)
	return startProbe(t, hardenedPath), startProbe(t, unhardenedPath)
}

// copyFile makes the second copy codesign will sign.
func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatalf("read %s: %v", from, err)
	}
	if err := os.WriteFile(to, data, 0o700); err != nil {
		t.Fatalf("write %s: %v", to, err)
	}
}

// signProbe signs one copy ad-hoc, with or without the hardened runtime. The
// only identity used is "-" (ad-hoc); no real signing identity is involved.
func signProbe(t *testing.T, path string, hardened bool) {
	t.Helper()
	args := []string{"-s", "-", "-i", probeIdentifier}
	if hardened {
		args = append(args, "-o", "runtime")
	}
	args = append(args, path)
	if out, err := exec.Command(CodesignPath, args...).CombinedOutput(); err != nil {
		t.Fatalf("codesign %s: %v\n%s", path, err, out)
	}
}

// startProbe runs one signed copy, registers its cleanup and reads its CDHash.
func startProbe(t *testing.T, path string) *probe {
	t.Helper()
	cmd := exec.Command(path)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", path, err)
	}
	p := &probe{pid: cmd.Process.Pid, cmd: cmd}
	t.Cleanup(p.stop)
	hash, err := readCDHash(context.Background(), path)
	if err != nil {
		t.Fatalf("read the CDHash of %s: %v", path, err)
	}
	p.cdhash = hash
	t.Logf("helperprobe %s CDHash=%s", filepath.Base(path), hash)
	return p
}

// readCDHash parses the CDHash= line codesign -dvvv writes to stderr.
func readCDHash(ctx context.Context, path string) (string, error) {
	cmd := exec.CommandContext(ctx, CodesignPath, "-dvvv", path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	for _, line := range strings.Split(stderr.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, "CDHash="); ok {
			return rest, nil
		}
	}
	return "", errors.New("codesign -dvvv printed no CDHash line")
}

// stop kills the probe if it still runs and reaps it. Calling it twice is
// harmless, so a test that needs the pid to be gone can stop it early.
func (p *probe) stop() {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	_ = p.cmd.Wait()
}

// cdhashRequirement is the designated requirement that names exactly the built
// and signed probe by its CDHash.
func cdhashRequirement(hash string) string {
	return `cdhash H"` + hash + `"`
}

// A cdhash requirement accepts the hardened ad-hoc signed probe: this is the
// accept path CI can prove without a Developer ID certificate.
func TestDarwinCdhashRequirementAccepts(t *testing.T) {
	hardened, _ := startProbes(t)
	if len(hardened.cdhash) != 40 {
		t.Fatalf("CDHash = %q, want 40 hex digits", hardened.cdhash)
	}
	err := CheckHelper(context.Background(), hardened.pid,
		Expect{Requirement: cdhashRequirement(hardened.cdhash), AllowUnhardened: false}, ExecRunner)
	if err != nil {
		t.Fatalf("CheckHelper = %v, want the hardened ad-hoc signed probe accepted", err)
	}
}

// The production Developer ID requirement refuses an ad-hoc signed binary: an
// ad-hoc signature is not anchored to Apple's Developer ID chain.
func TestDarwinProductionRequirementRefusesAdHoc(t *testing.T) {
	hardened, _ := startProbes(t)
	requirement, err := HelperRequirement("ABCDE12345", probeIdentifier)
	if err != nil {
		t.Fatalf("HelperRequirement = %v, want a requirement", err)
	}
	err = CheckHelper(context.Background(), hardened.pid,
		Expect{Requirement: requirement, AllowUnhardened: false}, ExecRunner)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "the Touch ID helper is not the signed tailkeeper helper") {
		t.Fatalf("message %q does not name the unsigned helper", e.Message)
	}
}

// The unhardened probe satisfies its own cdhash requirement, so it is refused
// by the flag check, not by the signature check.
func TestDarwinUnhardenedRefused(t *testing.T) {
	_, unhardened := startProbes(t)
	requirement := cdhashRequirement(unhardened.cdhash)
	if err := CheckHelper(context.Background(), unhardened.pid,
		Expect{Requirement: requirement, AllowUnhardened: true}, ExecRunner); err != nil {
		t.Fatalf("CheckHelper without the runtime requirement = %v, want the probe accepted", err)
	}
	err := CheckHelper(context.Background(), unhardened.pid,
		Expect{Requirement: requirement, AllowUnhardened: false}, ExecRunner)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "hardened runtime") {
		t.Fatalf("message %q does not say the hardened runtime is missing", e.Message)
	}
}

// N-3: a directory name can carry a newline and a line that looks exactly like
// codesign's CodeDirectory line. codesign prints Executable=<path> first, so the
// decoy is a whole line and carries the runtime flag; an unhardened helper
// started from that path must still be refused, and the refusal names the flags
// rather than the signature the probe does satisfy.
func TestDarwinNewlinePathCannotFakeHardenedRuntime(t *testing.T) {
	if _, err := os.Stat(CodesignPath); err != nil {
		t.Skipf("skipping: %s is not installed: %v", CodesignPath, err)
	}
	dir := t.TempDir()
	built := filepath.Join(dir, "helperprobe")
	build := exec.Command("go", "build", "-o", built, "./testdata/helperprobe")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helperprobe: %v\n%s", err, out)
	}
	decoy := filepath.Join(dir, "x\n"+strings.TrimSuffix(runtimeFlags, "\n"))
	if err := os.Mkdir(decoy, 0o700); err != nil {
		t.Fatalf("mkdir %q: %v", decoy, err)
	}
	path := filepath.Join(decoy, "helper-unhardened")
	copyFile(t, built, path)
	signProbe(t, path, false)
	p := startProbe(t, path)
	err := CheckHelper(context.Background(), p.pid,
		Expect{Requirement: cdhashRequirement(p.cdhash), AllowUnhardened: false}, ExecRunner)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "flags") {
		t.Fatalf("message %q does not say the flags could not be read", e.Message)
	}
}

// The cdhash matches but the identifier does not, so the requirement fails:
// the signature names another signer.
func TestDarwinWrongIdentifierRefused(t *testing.T) {
	hardened, _ := startProbes(t)
	requirement := cdhashRequirement(hardened.cdhash) + ` and identifier "dev.example.other"`
	_ = requireCode(t, CheckHelper(context.Background(), hardened.pid,
		Expect{Requirement: requirement, AllowUnhardened: false}, ExecRunner), tkerr.ApprovalDenied)
}

// A pid whose process has exited cannot be verified, so the check refuses it.
func TestDarwinExitedPidRefused(t *testing.T) {
	hardened, _ := startProbes(t)
	requirement := cdhashRequirement(hardened.cdhash)
	hardened.stop()
	_ = requireCode(t, CheckHelper(context.Background(), hardened.pid,
		Expect{Requirement: requirement, AllowUnhardened: false}, ExecRunner), tkerr.ApprovalDenied)
}

// The runner only starts absolute paths: a bare name would let PATH choose the
// binary that verifies the helper.
func TestExecRunnerRefusesRelativePath(t *testing.T) {
	if _, _, _, err := ExecRunner(context.Background(), "codesign", []string{"--version"}); err == nil {
		t.Fatal("ExecRunner started a relative path, want a refusal")
	}
}

// I-3: codesign prints Executable=<path> first, so a path that looks like a
// CodeDirectory line must not be read as the flags. The unhardened probe lives
// in such a directory; the decoy text names the runtime flag and the real
// CodeDirectory line does not, so only a check that reads the CodeDirectory line
// itself refuses it.
func TestXDarwinDecoyPathUnhardenedRefused(t *testing.T) {
	if _, err := os.Stat(CodesignPath); err != nil {
		t.Skipf("skipping: %s is not installed: %v", CodesignPath, err)
	}
	dir := t.TempDir()
	built := filepath.Join(dir, "helperprobe")
	build := exec.Command("go", "build", "-o", built, "./testdata/helperprobe")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helperprobe: %v\n%s", err, out)
	}
	decoy := filepath.Join(dir, "CodeDirectory v=20500 flags=0x10002(adhoc,runtime) hashes=1")
	if err := os.MkdirAll(decoy, 0o700); err != nil {
		t.Fatalf("make the decoy directory: %v", err)
	}
	path := filepath.Join(decoy, "helper-unhardened")
	copyFile(t, built, path)
	signProbe(t, path, false)
	p := startProbe(t, path)
	err := CheckHelper(context.Background(), p.pid,
		Expect{Requirement: cdhashRequirement(p.cdhash), AllowUnhardened: false}, ExecRunner)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "hardened runtime") {
		t.Fatalf("message %q does not say the hardened runtime is missing", e.Message)
	}
}

// M-7: the production requirement is compiled by the system's own requirement
// parser, not only compared as a string. csreq exits non-zero on a syntax error,
// so this is the check that the string S2b will sign against is well formed.
func TestXDarwinProductionRequirementCompiles(t *testing.T) {
	if _, err := os.Stat("/usr/bin/csreq"); err != nil {
		t.Skipf("skipping: /usr/bin/csreq is not installed: %v", err)
	}
	requirement, err := HelperRequirement("ABCDE12345", probeIdentifier)
	if err != nil {
		t.Fatalf("HelperRequirement = %v", err)
	}
	cmd := exec.Command("/usr/bin/csreq", "-r-", "-t")
	cmd.Stdin = strings.NewReader(requirement)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("csreq refused the production requirement: %v\n%s", err, out)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		t.Fatal("csreq printed no normalised requirement")
	}
}

// I-4: a command the runner starts sees an empty environment, so a DYLD_*
// variable set in tailkeeper's own environment cannot reach codesign.
func TestXExecRunnerStartsWithAnEmptyEnvironment(t *testing.T) {
	t.Setenv("TAILKEEPER_TEST_SENTINEL", "leaked")
	stdout, _, code, err := ExecRunner(context.Background(), "/usr/bin/env", nil)
	if err != nil || code != 0 {
		t.Fatalf("ExecRunner(/usr/bin/env) = %d, %v", code, err)
	}
	if len(stdout) != 0 {
		t.Fatalf("the command saw an environment: %q", stdout)
	}
}

// The runner reports a command's exit code with no error, and a command that
// could not start with an error and no exit code.
func TestExecRunnerReportsExitCode(t *testing.T) {
	_, _, code, err := ExecRunner(context.Background(), "/usr/bin/false", nil)
	if err != nil {
		t.Fatalf("ExecRunner(/usr/bin/false) = %v, want the exit code", err)
	}
	if code != 1 {
		t.Fatalf("ExecRunner(/usr/bin/false) exit code = %d, want 1", code)
	}
	if _, _, _, err := ExecRunner(context.Background(), "/nonexistent/tailkeeper-codesign", nil); err == nil {
		t.Fatal("ExecRunner started a missing absolute path, want an error")
	}
}

// signedProbeFile builds helperprobe, signs a copy ad-hoc (with the hardened
// runtime when asked) and returns the copy's path and CDHash. It does not start
// it: the bundle checks read the file on disk.
func signedProbeFile(t *testing.T, hardened bool) (path, cdhash string) {
	t.Helper()
	if _, err := os.Stat(CodesignPath); err != nil {
		t.Skipf("skipping: %s is not installed: %v", CodesignPath, err)
	}
	dir := t.TempDir()
	built := filepath.Join(dir, "helperprobe")
	build := exec.Command("go", "build", "-o", built, "./testdata/helperprobe")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helperprobe: %v\n%s", err, out)
	}
	path = filepath.Join(dir, "helper")
	copyFile(t, built, path)
	signProbe(t, path, hardened)
	cdhash, err := readCDHash(context.Background(), path)
	if err != nil {
		t.Fatalf("read the CDHash of %s: %v", path, err)
	}
	return path, cdhash
}

// The bundle check's real command lines are accepted by the real codesign: a
// hardened ad-hoc signed file satisfies the requirement that names its own cdhash.
func TestDarwinCheckBundleAcceptsAHardenedFileByCdhash(t *testing.T) {
	path, cdhash := signedProbeFile(t, true)
	if err := checkBundle(context.Background(), path, Expect{Requirement: cdhashRequirement(cdhash)}, ExecRunner); err != nil {
		t.Fatalf("checkBundle = %v, want the hardened ad-hoc signed file accepted", err)
	}
}

// A file changed after it was signed fails the strict verify, though the cdhash
// requirement still names the signature it carries.
func TestDarwinCheckBundleRefusesAFileChangedAfterSigning(t *testing.T) {
	path, cdhash := signedProbeFile(t, true)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatalf("open the signed file: %v", err)
	}
	if _, err := file.WriteString("changed after signing"); err != nil {
		t.Fatalf("append to the signed file: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close the signed file: %v", err)
	}
	err = checkBundle(context.Background(), path, Expect{Requirement: cdhashRequirement(cdhash)}, ExecRunner)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "not the signed tailkeeper helper") {
		t.Fatalf("message %q does not name the unsigned helper", e.Message)
	}
}

// A file signed without the hardened runtime satisfies its own cdhash requirement
// and is refused by the flag check.
func TestDarwinCheckBundleRefusesAnUnhardenedFile(t *testing.T) {
	path, cdhash := signedProbeFile(t, false)
	err := checkBundle(context.Background(), path, Expect{Requirement: cdhashRequirement(cdhash)}, ExecRunner)
	e := requireCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "hardened runtime") {
		t.Fatalf("message %q does not say the hardened runtime is missing", e.Message)
	}
}

// The production requirement refuses an ad-hoc signed file, whose signature is not
// anchored to Apple's Developer ID chain, and such a file has no Team ID to pin.
func TestDarwinProductionBundleChecksRefuseAnAdHocFile(t *testing.T) {
	path, _ := signedProbeFile(t, true)
	e := requireCode(t, CheckBundle(context.Background(), path, "ABCDE12345"), tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "not the signed tailkeeper helper") {
		t.Fatalf("message %q does not name the unsigned helper", e.Message)
	}
	teamID, err := TeamIDOf(context.Background(), path)
	e = requireCode(t, err, tkerr.ApprovalDenied)
	if teamID != "" || !strings.Contains(e.Message, "no Team ID") {
		t.Fatalf("TeamIDOf = %q, %v, want no Team ID for an ad-hoc signed file", teamID, err)
	}
	_ = requireCode(t, CheckBundle(context.Background(), path, "abcde12345"), tkerr.ConfigInvalid)
}
