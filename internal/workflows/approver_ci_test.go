package workflows

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestApproverCIStepsCannotBeSoftenedAndSwiftLintIsPinned holds final review
// F3 I-1 and VIGIL INFRA-001: the three macOS-only helper steps — the
// SwiftLint install, `make swift-lint` and `make approver-app-check` — must
// stay exactly as written (no continue-on-error on the step, the if exactly
// the macOS leg, no env or shell overrides), and SwiftLint must come from one
// pinned release verified by its published SHA-256 instead of an unpinned
// Homebrew formula that changes the judge under a green ratchet.
func TestApproverCIStepsCannotBeSoftenedAndSwiftLintIsPinned(t *testing.T) {
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	install, lint, check := -1, -1, -1
	for i, s := range j.Steps {
		switch {
		case strings.Contains(s.Run, "portable_swiftlint.zip"):
			install = i
		case s.Run == "make swift-lint":
			lint = i
		case s.Run == "make approver-app-check":
			check = i
		}
	}
	if install == -1 {
		t.Fatal("the macOS leg never downloads the pinned portable SwiftLint: an unpinned brew formula changes the judge under a green ratchet")
	}
	if lint == -1 {
		t.Fatal("the macOS leg does not run make swift-lint: the lint ratchet never runs in CI")
	}
	if check == -1 {
		t.Fatal("the macOS leg does not run make approver-app-check: the bundle's shape is never checked in CI")
	}
	for _, gate := range []struct {
		what string
		step step
	}{
		{"the SwiftLint install step", j.Steps[install]},
		{"the swift-lint step", j.Steps[lint]},
		{"the approver-app-check step", j.Steps[check]},
	} {
		if gate.step.If != "runner.os == 'macOS'" {
			t.Errorf("%s is gated by %q, want %q", gate.what, gate.step.If, "runner.os == 'macOS'")
		}
		if gate.step.ContinueOnError != nil {
			t.Errorf("%s sets continue-on-error %v: a failed step would not fail the job", gate.what, gate.step.ContinueOnError)
		}
		if gate.step.Shell != "" {
			t.Errorf("%s overrides the shell with %q: the step must run as the workflow writes it", gate.what, gate.step.Shell)
		}
		if len(gate.step.Env) != 0 {
			t.Errorf("%s sets env %v: no override belongs on a gate step", gate.what, gate.step.Env)
		}
	}
	run := j.Steps[install].Run
	for _, want := range []string{
		"https://github.com/realm/SwiftLint/releases/download/0.65.1/portable_swiftlint.zip",
		"c1e429b0599cf1b516f369a2d9ec04eaf0e436f3c12b637df8851fa52ff694d0",
		"shasum -a 256 -c",
	} {
		if !strings.Contains(run, want) {
			t.Errorf("the SwiftLint install step does not pin the release: it must hold %q", want)
		}
	}
	if strings.Contains(run, "brew install") {
		t.Error("the SwiftLint install step uses brew install: an unpinned formula changes the judge under a green ratchet")
	}
	for name, other := range wf.Jobs {
		for _, s := range other.Steps {
			if strings.Contains(s.Run, "brew install swiftlint") {
				t.Errorf("%s installs SwiftLint with brew: the pinned release is the only judge", name)
			}
			if name != "test-os" && (strings.Contains(s.Run, "swift-lint") || strings.Contains(s.Run, "approver-app-check")) {
				t.Errorf("%s job runs the approver's lint or bundle steps; they belong to the macOS leg of test-os only", name)
			}
		}
	}
	if install > lint {
		t.Errorf("SwiftLint is installed at step %d, after the lint step at %d", install, lint)
	}
	if check < lint {
		t.Errorf("the bundle check at step %d runs before the lint step at %d", check, lint)
	}
}

// TestTheSwiftTestStepRequiresAWindowSession holds final review F2 I-3 on the
// CI side: seven window tests skip when the runner has no display session,
// and a green run that skipped them proves nothing, so the swift-test step
// pins APPROVER_REQUIRE_WINDOW=1 and the Makefile target greps the XCTest
// output for skipped counts above zero and fails the job on one.
func TestTheSwiftTestStepRequiresAWindowSession(t *testing.T) {
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	s := swiftStep(t, j)
	if s.Env == nil || s.Env["APPROVER_REQUIRE_WINDOW"] != "1" {
		t.Fatalf("the swift-test step's env %v does not pin APPROVER_REQUIRE_WINDOW to \"1\": skipped window tests would read as a green run", s.Env)
	}
	data, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Join(approverTargetBody(string(data), "swift-test"), "\n")
	if !strings.Contains(body, "APPROVER_REQUIRE_WINDOW") {
		t.Error("the swift-test target never reads APPROVER_REQUIRE_WINDOW: CI cannot ask it to refuse a run with skipped window tests")
	}
	if !strings.Contains(body, `' skipped`) {
		t.Error("the swift-test target never greps the XCTest output for a skipped test: a skip on a display-less runner would read as a pass")
	}
}

// TestTheOwnerBuildChecksEveryEpochGroupAndCapturesItsProducers holds final
// review F3 M-1 and M-2 and VIGIL SEC-002 and CODE-002: the owner build must
// require every group the epoch needs (not merely one group under the team),
// capture every process substitution's producer in a variable first under
// set -e, take the version only from an exact vX.Y.Z tag, and take the
// ledger path as an explicit argument — no APPROVER_LEDGER environment
// override can point a build at a different Ledger copy.
func TestTheOwnerBuildChecksEveryEpochGroupAndCapturesItsProducers(t *testing.T) {
	build, err := os.ReadFile("../../macos/Approver/scripts/build-app.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(build)
	if !strings.Contains(text, "the profile does not grant every keychain access group this epoch needs") {
		t.Error("build-app.sh never requires every group the epoch needs: a profile granting ABCDE12345.com.other.app alone would build a helper whose keychain group the entitlement does not carry")
	}
	if strings.Contains(text, "< <(") {
		t.Error("build-app.sh still feeds a loop from a process substitution: under set -e a failing producer would be invisible")
	}
	if !strings.Contains(text, `grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$'`) {
		t.Error("build-app.sh does not filter version tags by ^v[0-9]+\\.[0-9]+\\.[0-9]+$: the glob accepts v1.2.3-rc1 and any tag text could inject plist content")
	}
	if strings.Contains(text, `tag -l 'v*.*.*'`) {
		t.Error("build-app.sh still takes the version from the v*.*.* glob instead of the exact vX.Y.Z pattern")
	}
	check, err := os.ReadFile("../../macos/Approver/scripts/check-bundle.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(check), "< <(") {
		t.Error("check-bundle.sh still feeds a loop from a process substitution: under set -e a failing producer would be invisible")
	}
	for _, name := range []string{"epoch.sh", "build-app.sh", "check-bundle.sh", "notarize.sh"} {
		data, err := os.ReadFile("../../macos/Approver/scripts/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "APPROVER_LEDGER") {
			t.Errorf("%s honours APPROVER_LEDGER: the ledger path must be an explicit argument, never an environment override", name)
		}
	}
	controls, err := os.ReadFile("../../macos/Approver/scripts/check-bundle-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	ctext := string(controls)
	if !strings.Contains(ctext, `approver_epoch_groups ABCDE12345 "$ledger"`) {
		t.Error("check-bundle-test.sh does not pass its scratch Ledger copy as an explicit argument to approver_epoch_groups")
	}
}

// TestCheckBundleTestHasASentinelAndTheS0ValueControls holds final review F3
// I-2 and I-4: check-bundle-test.sh must end with a sentinel that fails any
// early exit (a control script that dies at line one reads as a pass), the
// acceptance bundle's refusal must be a control there, and the checks with no
// control of their own — the application identifier's team prefix and suffix,
// the network.client value, the bundle identifier, a symlink, a
// Contents/Frameworks folder, a renamed executable and a byte changed after
// signing — must each have one.
func TestCheckBundleTestHasASentinelAndTheS0ValueControls(t *testing.T) {
	controls, err := os.ReadFile("../../macos/Approver/scripts/check-bundle-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	ctext := string(controls)
	if !strings.Contains(ctext, "ended before every control ran") {
		t.Error("check-bundle-test.sh has no sentinel: a script that dies at its first control exits 1 but prints no failure, and the Makefile cannot tell the two apart")
	}
	if !strings.Contains(ctext, "finished=false") || !strings.Contains(ctext, "finished=true") {
		t.Error("check-bundle-test.sh has no finished flag: the sentinel cannot distinguish an early exit from the final line")
	}
	if !strings.Contains(ctext, `[ "$#" -eq 2 ]`) {
		t.Error("check-bundle-test.sh does not require the acceptance bundle as its second argument: the acceptance refusal is not a control")
	}
	for _, want := range [][2]string{
		{"a wrong application-identifier team prefix", "the application identifier does not pair the team with dev.shadow.tailkeeper.approver"},
		{"a wrong application-identifier suffix", "the application identifier does not pair the team with dev.shadow.tailkeeper.approver"},
		{"a network.client switched off", "com.apple.security.network.client is not true"},
		{"a wrong CFBundleIdentifier", "the bundle identifier is not dev.shadow.tailkeeper.approver"},
		{"a symlink inside the bundle", "the bundle contains a symlink"},
		{"a Contents/Frameworks folder", "the bundle has Contents/Frameworks"},
		{"a renamed executable", "the executable is not Contents/MacOS/approver"},
		{"a byte changed after signing", "the signature does not verify"},
		{"an acceptance bundle that passes the check", "the acceptance bundle passed the shape check"},
	} {
		if !strings.Contains(ctext, want[1]) {
			t.Errorf("check-bundle-test.sh holds no control for %s (no expectation of %q)", want[0], want[1])
		}
	}
}

// TestMakeApproverAppCheckRequiresEveryControlBehaved holds the Makefile half
// of final review F3 I-2: approver-app-check must require the script's own
// final line, so a rewritten check-bundle-test.sh that fails early cannot be
// waved through by the sentinel's absence alone.
func TestMakeApproverAppCheckRequiresEveryControlBehaved(t *testing.T) {
	data, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	check := strings.Join(approverTargetBody(string(data), "approver-app-check"), "\n")
	if !strings.Contains(check, "every control behaved") {
		t.Error("approver-app-check does not require check-bundle-test.sh's final line: an early exit inside the control script would read as a pass")
	}
	if !strings.Contains(check, `check-bundle-test.sh "macos/Approver/build/adhoc/tailkeeper Approver.app" "macos/Approver/build/acceptance/tailkeeper Approver.app"`) {
		t.Error("approver-app-check does not hand check-bundle-test.sh both bundles: the acceptance refusal is unproven in CI")
	}
}

// TestTheBundleCheckNamesEveryAcceptanceProbe holds final review F3 M-4 and
// VIGIL CODE-001: every probe name Acceptance.swift accepts must be checked
// in the release binary (or be one of the three short words released code
// already carries), the check's list must hold no stale name, and the
// comment above the list must say how many names it checks.
func TestTheBundleCheckNamesEveryAcceptanceProbe(t *testing.T) {
	data, err := os.ReadFile("../../macos/Approver/Sources/approver/Acceptance.swift")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)static let probeNames = \[(.*?)\]`).FindStringSubmatch(string(data))
	if block == nil {
		t.Fatal("Acceptance.swift has no probeNames array")
	}
	var probes []string
	for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(block[1], -1) {
		probes = append(probes, m[1])
	}
	script, err := os.ReadFile("../../macos/Approver/scripts/check-bundle.sh")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^for name in (.*); do$`).FindStringSubmatch(string(script))
	if line == nil {
		t.Fatal("check-bundle.sh has no probe-name list")
	}
	list := strings.Fields(line[1])
	exceptions := []string{"keychain", "keys", "either"}
	for _, probe := range probes {
		if !slices.Contains(list, probe) && !slices.Contains(exceptions, probe) {
			t.Errorf("the probe %q is neither checked in the release binary nor one of the documented short words %v: a release build could carry it unchallenged", probe, exceptions)
		}
	}
	for _, name := range list {
		if !slices.Contains(probes, name) && name != "acceptance" {
			t.Errorf("check-bundle.sh checks %q, which is no probe name and not the acceptance backstop: a stale name", name)
		}
	}
	comment := regexp.MustCompile(fmt.Sprintf(`(?m)^.*\b%d checked names\b`, len(list)))
	if !comment.MatchString(string(script)) {
		t.Errorf("the comment above the probe list does not say %d checked names: the count drifts from the list", len(list))
	}
}

// TestTheAccessGroupFormatAgreesBetweenSwiftAndShell holds final review F3
// M-5: Keychain.swift and epoch.sh build the same group name from the team
// and the epoch through two different format strings; a change on one side
// only would make the entitlement list groups the helper never uses. The
// comparison does not stop at the two literals: it runs the real epoch.sh
// through its two-argument approver_epoch_groups form — the explicit-ledger
// interface this task introduces — against a scratch Ledger copy at epoch 2,
// and requires every printed group to be one the Swift format spells.
func TestTheAccessGroupFormatAgreesBetweenSwiftAndShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("epoch.sh is a bash script; Windows has no bash to run it with")
	}
	data, err := os.ReadFile("../../macos/Approver/Sources/ApproverPlatform/Keychain.swift")
	if err != nil {
		t.Fatal(err)
	}
	swift := regexp.MustCompile(`"\\\((\w+)\)\.(.*)e\\\((\w+)\)"`).FindStringSubmatch(string(data))
	if swift == nil {
		t.Fatal("Keychain.swift has no accessGroup format string of the form \"\\(teamID)….e\\(epoch)\"")
	}
	epoch, err := os.ReadFile("../../macos/Approver/scripts/epoch.sh")
	if err != nil {
		t.Fatal(err)
	}
	shell := regexp.MustCompile(`'%s\.(.*)e%s`).FindStringSubmatch(string(epoch))
	if shell == nil {
		t.Fatal("epoch.sh has no printf group format to compare the Swift one against")
	}
	if swift[2] != shell[1] {
		t.Errorf("the group format differs: Keychain.swift builds <team>%se<epoch>, epoch.sh builds <team>%se<epoch>", swift[2], shell[1])
	}
	if swift[1] != "teamID" || swift[3] != "epoch" {
		t.Errorf("Keychain.swift's format string takes the team from %q and the epoch from %q, want teamID and epoch", swift[1], swift[3])
	}
	// The format, run: the two-argument approver_epoch_groups form reads the
	// scratch Ledger copy as an explicit argument and prints the groups the
	// Swift format spells, the current epoch first.
	here, err := filepath.Abs("../../macos/Approver/scripts")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ledger := filepath.Join(dir, "Ledger.swift")
	if err := os.WriteFile(ledger, []byte("public let securityEpoch = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", `. "$ledger_dir/epoch.sh" && approver_epoch_groups ABCDE12345 "$ledger"`)
	cmd.Env = append(os.Environ(), "ledger_dir="+here, "ledger="+ledger)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("approver_epoch_groups refused the explicit ledger argument: %v (%s)", err, out)
	}
	want := "ABCDE12345.dev.shadow.tailkeeper.approver.e2\nABCDE12345.dev.shadow.tailkeeper.approver.e1\n"
	if string(out) != want {
		t.Errorf("approver_epoch_groups with an explicit ledger printed %q, want %q", out, want)
	}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if !strings.HasPrefix(line, "ABCDE12345."+swift[2]+"e") {
			t.Errorf("epoch.sh printed %q, which the Swift format <team>.%se<epoch> does not spell", line, swift[2])
		}
	}
}
