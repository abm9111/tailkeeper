package workflows

import (
	"os"
	"strings"
	"testing"
)

// approverTargetBody returns the command lines of one Makefile target, each
// without its leading tab, collecting the lines inside `ifeq`/`else`/`endif`
// guards too (the approver targets are Darwin-guarded, which makeRecipe,
// written for plain recipes, cannot read past).
func approverTargetBody(makefile, target string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(makefile, "\n") {
		switch {
		case !in:
			in = strings.HasPrefix(line, target+":")
		case strings.HasPrefix(line, "\t"):
			out = append(out, strings.TrimPrefix(line, "\t"))
		case strings.TrimSpace(line) == "":
		case strings.HasPrefix(line, "ifeq ("), line == "else", line == "endif":
		default:
			return out
		}
	}
	return out
}

// TestCIBuildsAndChecksTheAdHocApproverBundle holds the macOS CI leg that
// slice 2b's bundle check needs (ruling B11): the test-os job must install
// SwiftLint and print its version (B10), run the lint ratchet, and build the
// ad-hoc bundle and run check-bundle.sh on it, each gated to the macOS leg of
// test-os and none of it in any other job. Without the step, the bundle's
// shape is never checked anywhere the owner does not run by hand.
func TestCIBuildsAndChecksTheAdHocApproverBundle(t *testing.T) {
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	install, lint, check := -1, -1, -1
	for i, s := range j.Steps {
		if strings.Contains(s.Run, "brew install swiftlint") && strings.Contains(s.Run, "swiftlint --version") {
			install = i
		}
		if s.Run == "make swift-lint" {
			lint = i
		}
		if s.Run == "make approver-app-check" {
			check = i
			if s.If != "runner.os == 'macOS'" {
				t.Errorf("the approver-app-check step is gated by %q, want %q", s.If, "runner.os == 'macOS'")
			}
		}
	}
	if install == -1 {
		t.Fatal("the macOS leg never installs SwiftLint and prints its version: the ratchet's judge is unknown in CI")
	}
	if lint == -1 {
		t.Fatal("the macOS leg does not run make swift-lint: the lint ratchet never runs in CI")
	}
	if install > lint {
		t.Errorf("SwiftLint is installed at step %d, after the lint step at %d", install, lint)
	}
	if check == -1 {
		t.Fatal("the macOS leg does not run make approver-app-check: the bundle's shape is never checked in CI")
	}
	if check < lint {
		t.Errorf("the bundle check at step %d runs before the lint step at %d", check, lint)
	}
	for name, other := range wf.Jobs {
		if name == "test-os" {
			continue
		}
		for _, s := range other.Steps {
			if strings.Contains(s.Run, "approver-app-check") || strings.Contains(s.Run, "swift-lint") {
				t.Errorf("%s job runs the approver's bundle or lint steps; they belong to the macOS leg of test-os only", name)
			}
		}
	}
}

// TestTheApproverBundleTargetsExist holds the Makefile side of B11: the
// owner's signed target runs the build script, the CI target runs the ad-hoc
// build and then check-bundle.sh, and the actionlint target shellchecks the
// helper's scripts like the repository's own.
func TestTheApproverBundleTargetsExist(t *testing.T) {
	data, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	makefile := string(data)
	owner := approverTargetBody(makefile, "approver-app")
	if len(owner) == 0 {
		t.Fatal("the Makefile has no approver-app target: the owner has nothing to build the bundle with")
	}
	if !strings.Contains(strings.Join(owner, "\n"), "bash macos/Approver/scripts/build-app.sh") {
		t.Error("approver-app does not run macos/Approver/scripts/build-app.sh")
	}
	check := approverTargetBody(makefile, "approver-app-check")
	if len(check) == 0 {
		t.Fatal("the Makefile has no approver-app-check target: CI has nothing to run")
	}
	joined := strings.Join(check, "\n")
	if !strings.Contains(joined, "bash macos/Approver/scripts/build-app.sh --adhoc") {
		t.Error("approver-app-check does not build the bundle with --adhoc")
	}
	if !strings.Contains(joined, `bash macos/Approver/scripts/check-bundle.sh --adhoc "macos/Approver/build/tailkeeper Approver.app"`) {
		t.Error(`approver-app-check does not run check-bundle.sh --adhoc on "macos/Approver/build/tailkeeper Approver.app"`)
	}
	action := approverTargetBody(makefile, "actionlint")
	found := false
	for _, line := range action {
		if line == "shellcheck macos/Approver/scripts/*.sh" {
			found = true
		}
	}
	if !found {
		t.Error("the actionlint target does not shellcheck macos/Approver/scripts/*.sh: the helper's scripts go unchecked")
	}
}

// TestTheApproverScriptsFailClosed holds the shape of the three scripts B11
// adds: each is a bash script that fails closed from its first line, the
// build script knows both signing modes and the acceptance build, and the
// check script checks the identifier, the executable, the exact entitlement
// key set (which is what refuses get-task-allow) and the access groups.
func TestTheApproverScriptsFailClosed(t *testing.T) {
	for _, name := range []string{"build-app.sh", "notarize.sh", "check-bundle.sh"} {
		data, err := os.ReadFile("../../macos/Approver/scripts/" + name)
		if err != nil {
			t.Fatalf("macos/Approver/scripts/%s is missing: %v", name, err)
		}
		text := string(data)
		if !strings.HasPrefix(text, "#!/bin/bash\n") {
			t.Errorf("%s does not start with the bash shebang", name)
		}
		if !strings.Contains(text, "set -euo pipefail") {
			t.Errorf("%s does not set -euo pipefail: a failed step would not stop it", name)
		}
	}
	build, err := os.ReadFile("../../macos/Approver/scripts/build-app.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(build)
	for _, flag := range []string{"--adhoc", "--acceptance", "--out", "APPROVER_PROFILE", "APPROVER_ACCEPTANCE"} {
		if !strings.Contains(text, flag) {
			t.Errorf("build-app.sh does not know %s", flag)
		}
	}
	check, err := os.ReadFile("../../macos/Approver/scripts/check-bundle.sh")
	if err != nil {
		t.Fatal(err)
	}
	text = string(check)
	for _, want := range []string{
		"dev.shadow.tailkeeper.approver",
		"Contents/MacOS/approver",
		"the entitlement keys are not exactly the five ruling B11 names",
		"com.apple.security.keychain-access-groups",
		"com.apple.security.app-sandbox",
		"com.apple.security.network.client",
		"com.apple.developer.team-identifier",
		"--adhoc",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("check-bundle.sh does not check %s", want)
		}
	}
}
