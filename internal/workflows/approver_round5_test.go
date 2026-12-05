package workflows

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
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

const (
	pinnedSwiftLintURL    = "https://github.com/realm/SwiftLint/releases/download/0.65.1/portable_swiftlint.zip"
	pinnedSwiftLintSHA256 = "c1e429b0599cf1b516f369a2d9ec04eaf0e436f3c12b637df8851fa52ff694d0"
)

// buildPortableSwiftLintZip builds a local archive matching the layout of
// SwiftLint 0.65.1's portable_swiftlint.zip (`swiftlint` and `LICENSE`). No
// test ever downloads anything from the network.
func buildPortableSwiftLintZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	binHeader := &zip.FileHeader{Name: "swiftlint", Method: zip.Deflate}
	binHeader.SetMode(0o755)
	binWriter, err := zw.CreateHeader(binHeader)
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then\n\techo 0.65.1\n\texit 0\nfi\necho \"unexpected arguments: $*\" >&2\nexit 1\n"
	if _, err := binWriter.Write([]byte(script)); err != nil {
		t.Fatal(err)
	}

	licHeader := &zip.FileHeader{Name: "LICENSE", Method: zip.Deflate}
	licHeader.SetMode(0o644)
	licWriter, err := zw.CreateHeader(licHeader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := licWriter.Write([]byte("MIT\n")); err != nil {
		t.Fatal(err)
	}

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type installStepOutcome struct {
	out        string
	code       int
	unzipCalls string
	githubPath string
	binExists  bool
}

// runSwiftLintInstallScript executes a verify.yml Install SwiftLint `run:`
// body under `bash -eo pipefail` (GitHub Actions' default macOS shell) with
// curl stubbed to copy zipPath and unzip wrapped to record calls before
// delegating to the host's unzip.
func runSwiftLintInstallScript(t *testing.T, script, zipPath string) installStepOutcome {
	t.Helper()
	realUnzip, err := exec.LookPath("unzip")
	if err != nil {
		t.Fatalf("unzip is required to exercise the SwiftLint step: %v", err)
	}
	work := t.TempDir()
	runnerTemp := filepath.Join(work, "runner-temp")
	if err := os.MkdirAll(runnerTemp, 0o755); err != nil {
		t.Fatal(err)
	}
	githubPath := filepath.Join(work, "github-path")
	if err := os.WriteFile(githubPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	unzipLog := filepath.Join(work, "unzip-calls")
	stubBin := filepath.Join(work, "bin")
	if err := os.MkdirAll(stubBin, 0o755); err != nil {
		t.Fatal(err)
	}
	curlStub := "#!/bin/bash\nset -euo pipefail\nout=\"\"\nurl=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n\tcase \"$1\" in\n\t-o)\n\t\tout=$2\n\t\tshift 2\n\t\t;;\n\t-*)\n\t\tshift\n\t\t;;\n\t*)\n\t\turl=$1\n\t\tshift\n\t\t;;\n\tesac\ndone\n[ \"$url\" = \"" + pinnedSwiftLintURL + "\" ] || { echo \"stub curl: unexpected URL $url\" >&2; exit 64; }\n[ -n \"$out\" ] || { echo \"stub curl: missing -o\" >&2; exit 64; }\ncp \"$STUB_CURL_ZIP\" \"$out\"\n"
	if err := os.WriteFile(filepath.Join(stubBin, "curl"), []byte(curlStub), 0o755); err != nil {
		t.Fatal(err)
	}
	unzipStub := "#!/bin/bash\nset -euo pipefail\nprintf 'unzip\\n' >> \"$STUB_UNZIP_LOG\"\nexec \"" + realUnzip + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(stubBin, "unzip"), []byte(unzipStub), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", "-eo", "pipefail", "-c", script)
	cmd.Dir = work
	cmd.Env = append(cleanSubprocessEnv(),
		"RUNNER_TEMP="+runnerTemp,
		"GITHUB_PATH="+githubPath,
		"STUB_CURL_ZIP="+zipPath,
		"STUB_UNZIP_LOG="+unzipLog,
		"PATH="+stubBin+":"+os.Getenv("PATH"),
	)
	out, runErr := cmd.CombinedOutput()
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			t.Fatal(runErr)
		}
	}
	calls, readErr := os.ReadFile(unzipLog)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	pathBytes, err := os.ReadFile(githubPath)
	if err != nil {
		t.Fatal(err)
	}
	_, statErr := os.Stat(filepath.Join(runnerTemp, "swiftlint-bin", "swiftlint"))
	return installStepOutcome{
		out:        string(out),
		code:       code,
		unzipCalls: string(calls),
		githubPath: strings.TrimSpace(string(pathBytes)),
		binExists:  statErr == nil,
	}
}

func cleanSubprocessEnv() []string {
	var kept []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "MAKEFLAGS=") ||
			strings.HasPrefix(kv, "MFLAGS=") ||
			strings.HasPrefix(kv, "MAKELEVEL=") ||
			strings.HasPrefix(kv, "SWIFT_TEST_FLAGS=") ||
			strings.HasPrefix(kv, "APPROVER_REQUIRE_WINDOW=") ||
			strings.HasPrefix(kv, "STUB_") ||
			strings.HasPrefix(kv, "PATH=") {
			continue
		}
		kept = append(kept, kv)
	}
	return kept
}

// TestSwiftLintCIStepRunsTheBinaryFromTheCheckedArchive holds re-check G item
// 2 and the VIGIL INFRA-001 checksum survivors: SwiftLint 0.65.1's portable
// zip holds `swiftlint` and `LICENSE`, so the step must run `"$tmp/swiftlint"`,
// check the exact file curl downloaded before `unzip` with no `|| true`, pass
// when the archive matches its digest, and stop before `unzip` when the
// archive's bytes do not match.
func TestSwiftLintCIStepRunsTheBinaryFromTheCheckedArchive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the workflow step is a bash script driven through curl and unzip stand-ins")
	}
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	var run string
	for _, s := range j.Steps {
		if strings.Contains(s.Run, "portable_swiftlint.zip") {
			run = s.Run
			break
		}
	}
	if run == "" {
		t.Fatal("verify.yml has no Install SwiftLint step")
	}
	if !strings.Contains(run, "\"$tmp/swiftlint\" --version") {
		t.Errorf("the Install SwiftLint step does not run \"$tmp/swiftlint\" --version:\n%s", run)
	}
	if strings.Contains(run, "portable_swiftlint\" --version") {
		t.Errorf("the Install SwiftLint step runs portable_swiftlint, which the 0.65.1 zip does not hold:\n%s", run)
	}
	if strings.Contains(run, "|| true") || strings.Contains(run, "set +e") {
		t.Errorf("the Install SwiftLint step softens a failure in its shell:\n%s", run)
	}
	dlMatch := regexp.MustCompile(`curl\b[^\n]*-o\s+"([^"]+)"`).FindStringSubmatch(run)
	shaMatch := regexp.MustCompile(`printf\s+'%s\s+%s\\n'\s+` + pinnedSwiftLintSHA256 + `\s+"([^"]+)"\s*>\s*"([^"]+)"`).FindStringSubmatch(run)
	if dlMatch == nil || shaMatch == nil {
		t.Fatalf("cannot match the downloaded file and the sha256 line in:\n%s", run)
	}
	if dlMatch[1] != shaMatch[1] {
		t.Errorf("curl writes %q while the sha256 file checks %q", dlMatch[1], shaMatch[1])
	}
	checkLine := fmt.Sprintf("shasum -a 256 -c %q", shaMatch[2])
	shasumPos := strings.Index(run, checkLine)
	unzipPos := strings.Index(run, "unzip ")
	if shasumPos == -1 || unzipPos == -1 || shasumPos > unzipPos {
		t.Errorf("the step must run %s before unzip (shasum=%d, unzip=%d):\n%s", checkLine, shasumPos, unzipPos, run)
	}
	if strings.Count(run, pinnedSwiftLintSHA256) != 1 {
		t.Fatalf("expected exactly one occurrence of the pinned SHA-256 in:\n%s", run)
	}

	zipBytes := buildPortableSwiftLintZip(t)
	goodDigest := fmt.Sprintf("%x", sha256.Sum256(zipBytes))
	dir := t.TempDir()
	goodZip := filepath.Join(dir, "good.zip")
	if err := os.WriteFile(goodZip, zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	badZip := filepath.Join(dir, "bad.zip")
	if err := os.WriteFile(badZip, append(slices.Clone(zipBytes), '!'), 0o600); err != nil {
		t.Fatal(err)
	}

	script := strings.Replace(run, pinnedSwiftLintSHA256, goodDigest, 1)

	good := runSwiftLintInstallScript(t, script, goodZip)
	if good.code != 0 {
		t.Fatalf("with the right digest the step exited %d:\n%s", good.code, good.out)
	}
	if !strings.Contains(good.out, "0.65.1") {
		t.Errorf("the step did not print the unpacked swiftlint's version:\n%s", good.out)
	}
	if good.unzipCalls != "unzip\n" {
		t.Errorf("expected exactly one unzip call, got %q", good.unzipCalls)
	}
	if !good.binExists || !strings.HasSuffix(good.githubPath, "/swiftlint-bin") {
		t.Errorf("expected unpacked swiftlint on GITHUB_PATH, binExists=%v githubPath=%q", good.binExists, good.githubPath)
	}

	bad := runSwiftLintInstallScript(t, script, badZip)
	if bad.code == 0 {
		t.Fatalf("with a wrong digest the step exited 0:\n%s", bad.out)
	}
	if bad.unzipCalls != "" || bad.binExists {
		t.Fatalf("with a wrong digest the step reached unzip (calls=%q, binExists=%v):\n%s", bad.unzipCalls, bad.binExists, bad.out)
	}

	// Self-checks for the three checksum weakenings from re-check G: softening
	// shasum with `|| true`, unpacking before checking, or checking another
	// file must each fail one of the two runs above.
	softened := strings.Replace(script, checkLine, checkLine+" || true", 1)
	if res := runSwiftLintInstallScript(t, softened, badZip); res.code != 0 && res.unzipCalls == "" {
		t.Fatal("a softened `shasum || true` neither exited 0 nor reached unzip")
	}
	reordered := "unzip -q -o \"$tmp/portable_swiftlint.zip\" -d \"$tmp\"\n" + strings.Replace(script, "unzip -q -o \"$tmp/portable_swiftlint.zip\" -d \"$tmp\"\n", "", 1)
	if res := runSwiftLintInstallScript(t, reordered, badZip); res.unzipCalls == "" {
		t.Fatal("moving unzip before shasum left unzip unrecorded on a bad digest")
	}
	wrongTarget := "printf 'other\\n' > \"$tmp/other.zip\"\n" + strings.Replace(script, "\""+shaMatch[1]+"\" >", "\"$tmp/other.zip\" >", 1)
	if res := runSwiftLintInstallScript(t, wrongTarget, goodZip); res.code == 0 {
		t.Fatal("checking a file other than the downloaded zip still passed the good-digest run")
	}
}

// TestMakefileSwiftLintAndSwiftTestGuardsRunAndRefuse holds final review F3
// I-3's residue and re-check G item 3: instead of grepping Makefile text
// alone, this runs `make swift-lint` and `make swift-test` against a copy of
// the real Makefile with stand-in `uname`, `swiftlint` and `swift` binaries,
// requiring `// swiftlint:disable` in a temporary source to fail `swift-lint`,
// a skipped XCTest to fail `swift-test` under `APPROVER_REQUIRE_WINDOW=1`, and
// an XCTest bundle that starts without a matching passed line (or runs no
// bundle at all) to fail `swift-test`.
func TestMakefileSwiftLintAndSwiftTestGuardsRunAndRefuse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the swift-lint and swift-test targets are POSIX shell recipes run by make")
	}
	makefileBytes, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "Makefile"), makefileBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	sources := filepath.Join(work, "macos", "Approver", "Sources")
	if err := os.MkdirAll(sources, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sources, "Clean.swift"), []byte("public enum Clean {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stubBin := filepath.Join(work, "bin")
	if err := os.MkdirAll(stubBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubBin, "uname"), []byte("#!/bin/sh\necho Darwin\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	swiftlintStub := "#!/bin/sh\nset -eu\ncase \"$(pwd)\" in\n*/macos/Approver) ;;\n*) echo \"stub swiftlint: wrong working directory $(pwd)\" >&2; exit 64 ;;\nesac\n[ \"$*\" = \"lint --strict\" ] || { echo \"stub swiftlint: unexpected args $*\" >&2; exit 64; }\nexit \"${STUB_SWIFTLINT_EXIT:-0}\"\n"
	if err := os.WriteFile(filepath.Join(stubBin, "swiftlint"), []byte(swiftlintStub), 0o755); err != nil {
		t.Fatal(err)
	}
	swiftStub := "#!/bin/sh\nset -eu\nprintf '%s' \"${STUB_SWIFT_OUT:-}\"\nexit \"${STUB_SWIFT_EXIT:-0}\"\n"
	if err := os.WriteFile(filepath.Join(stubBin, "swift"), []byte(swiftStub), 0o755); err != nil {
		t.Fatal(err)
	}

	runMake := func(target string, extraEnv ...string) (string, int) {
		t.Helper()
		cmd := exec.Command("make", target)
		cmd.Dir = work
		env := append(cleanSubprocessEnv(), "PATH="+stubBin+":"+os.Getenv("PATH"))
		cmd.Env = append(env, extraEnv...)
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			return string(out), 0
		}
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			return string(out), ee.ExitCode()
		}
		t.Fatal(runErr)
		return "", 1
	}

	if out, code := runMake("swift-lint"); code != 0 {
		t.Fatalf("clean swift-lint exited %d:\n%s", code, out)
	}

	disabledFile := filepath.Join(sources, "Disabled.swift")
	if err := os.WriteFile(disabledFile, []byte("// swiftlint:disable:next force_cast\npublic enum Disabled {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := runMake("swift-lint"); code == 0 || !strings.Contains(out, "swiftlint:disable") {
		t.Errorf("swift-lint with a swiftlint:disable source: exit %d, output:\n%s", code, out)
	}
	if err := os.Remove(disabledFile); err != nil {
		t.Fatal(err)
	}

	passingLog := "Test Suite 'ApproverCoreTests.xctest' started at 2026-12-02 00:00:00.000.\n" +
		"Test Suite 'ApproverCoreTests.xctest' passed at 2026-12-02 00:00:00.010.\n" +
		"Test Suite 'ApproverUITests.xctest' started at 2026-12-02 00:00:00.011.\n" +
		"Test Suite 'ApproverUITests.xctest' passed at 2026-12-02 00:00:00.020.\n"
	if out, code := runMake("swift-test", "APPROVER_REQUIRE_WINDOW=1", "STUB_SWIFT_OUT="+passingLog); code != 0 {
		t.Fatalf("passing swift-test exited %d:\n%s", code, out)
	}

	skippedLog := "Test Suite 'ApproverUITests.xctest' started at 2026-12-02 00:00:00.000.\n" +
		"Test Case '-[ApproverUITests.WindowTests testPopup]' skipped (0.001 seconds).\n" +
		"Test Suite 'ApproverUITests.xctest' passed at 2026-12-02 00:00:00.002.\n" +
		"\t Executed 1 test, with 1 test skipped (0 unexpected) in 0.001 (0.002) seconds\n"
	if out, code := runMake("swift-test", "STUB_SWIFT_OUT="+skippedLog); code != 0 {
		t.Fatalf("swift-test without APPROVER_REQUIRE_WINDOW exited %d on a local skip:\n%s", code, out)
	}
	if out, code := runMake("swift-test", "APPROVER_REQUIRE_WINDOW=1", "STUB_SWIFT_OUT="+skippedLog); code == 0 || !strings.Contains(out, "APPROVER_REQUIRE_WINDOW=1") {
		t.Errorf("swift-test under APPROVER_REQUIRE_WINDOW=1 with a skipped test: exit %d, output:\n%s", code, out)
	}

	unfinishedLog := "Test Suite 'ApproverCoreTests.xctest' started at 2026-12-02 00:00:00.000.\n" +
		"Test Suite 'ApproverCoreTests.xctest' passed at 2026-12-02 00:00:00.010.\n" +
		"Test Suite 'ApproverUITests.xctest' started at 2026-12-02 00:00:00.011.\n" +
		"Test Case '-[ApproverUITests.WindowTests testQuit]' started.\n"
	if out, code := runMake("swift-test", "STUB_SWIFT_OUT="+unfinishedLog); code == 0 || !strings.Contains(out, "ApproverUITests.xctest") {
		t.Errorf("swift-test when ApproverUITests.xctest exited 0 mid-bundle without passing: exit %d, output:\n%s", code, out)
	}

	if out, code := runMake("swift-test", "STUB_SWIFT_OUT=Build complete!\n"); code == 0 {
		t.Errorf("swift-test when no XCTest bundle ran exited 0:\n%s", out)
	}
}

// TestEpochScriptRefusesBadLedgersAndBuildMatchesGroupsWhole holds VIGIL
// CODE-002's residue and the re-check G group-matching minor: a missing,
// zero, leading-zero, duplicate or typed `securityEpoch` line in Ledger.swift
// must fail both `approver_epoch` and `approver_epoch_groups` even inside an
// `if` condition where `set -e` is inactive in bash functions, and
// `build-app.sh` must compare wanted epoch groups as whole entries rather than
// substrings (`e1` in `e10`).
func TestEpochScriptRefusesBadLedgersAndBuildMatchesGroupsWhole(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("it runs epoch.sh in bash subshells")
	}
	here, err := filepath.Abs("../../macos/Approver/scripts")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		missing bool
	}{
		{"typed declaration", "public let securityEpoch: Int = 1\n", false},
		{"zero epoch", "public let securityEpoch = 0\n", false},
		{"negative epoch", "public let securityEpoch = -1\n", false},
		{"leading zero", "public let securityEpoch = 01\n", false},
		{"non-numeric", "public let securityEpoch = one\n", false},
		{"duplicate epoch lines", "public let securityEpoch = 1\npublic let securityEpoch = 2\n", false},
		{"no epoch line", "public let somethingElse = 1\n", false},
		{"missing ledger file", "", true},
	}
	for i, tc := range cases {
		ledger := filepath.Join(dir, fmt.Sprintf("Ledger-%d.swift", i))
		if !tc.missing {
			if err := os.WriteFile(ledger, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// Run inside `if out=$(...)` so bash disables `set -e` inside the
		// function body: only an explicit `|| return 1` stops it.
		cmd := exec.Command("bash", "-c", `set -euo pipefail; . "$1/epoch.sh"; if out=$(approver_epoch_groups ABCDE12345 "$2" 2>/dev/null); then printf 'SURVIVED:%s' "$out"; exit 0; fi; exit 1`, "bash", here, ledger)
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			t.Errorf("%s: approver_epoch_groups succeeded inside `if` (%s)", tc.name, out)
		}
	}

	buildBytes, err := os.ReadFile("../../macos/Approver/scripts/build-app.sh")
	if err != nil {
		t.Fatal(err)
	}
	build := string(buildBytes)
	if strings.Contains(build, `*"$wanted"*`) {
		t.Error("build-app.sh still matches wanted epoch groups by substring (*\"$wanted\"*): e10 satisfies e1")
	}
	if !strings.Contains(build, `[ "$granted" = "$wanted" ]`) {
		t.Error("build-app.sh does not compare profile groups against wanted epoch groups as whole entries")
	}

	controlsBytes, err := os.ReadFile("../../macos/Approver/scripts/check-bundle-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	controls := string(controlsBytes)
	for _, want := range []string{
		"public let securityEpoch: Int = 1",
		"ABCDE12345.dev.shadow.tailkeeper.approver.e10",
	} {
		if !strings.Contains(controls, want) {
			t.Errorf("check-bundle-test.sh lacks the control containing %q", want)
		}
	}
}

// TestBundleCheckPinsStrictVerifyAndCommentsMatch holds plant S6b and the
// comment drift minors from re-check G: `check-bundle.sh` pins `--verify
// --strict` on its signature check while `check-bundle-test.sh` feeds it an
// ad-hoc bundle with a resource fork on the executable (which non-strict
// `codesign --verify` accepts and `--strict` refuses), `.swiftlint.yml`'s
// header states the 813-line file limit configured below it, and the Makefile
// and workflow comments no longer claim there are only seven window tests.
func TestBundleCheckPinsStrictVerifyAndCommentsMatch(t *testing.T) {
	checkBytes, err := os.ReadFile("../../macos/Approver/scripts/check-bundle.sh")
	if err != nil {
		t.Fatal(err)
	}
	exactStrict := regexp.MustCompile(`(?m)^if ! codesign --verify --strict "\$app" >/dev/null 2>&1; then$`)
	if !exactStrict.MatchString(string(checkBytes)) {
		t.Error("check-bundle.sh does not pin `if ! codesign --verify --strict \"$app\" >/dev/null 2>&1; then` on its own line")
	}

	controlsBytes, err := os.ReadFile("../../macos/Approver/scripts/check-bundle-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(controlsBytes), "com.apple.ResourceFork") {
		t.Error("check-bundle-test.sh has no sideband control proving a bundle that passes non-strict codesign --verify is refused")
	}

	lintBytes, err := os.ReadFile("../../macos/Approver/.swiftlint.yml")
	if err != nil {
		t.Fatal(err)
	}
	lint := string(lintBytes)
	if !strings.Contains(lint, "# file length 813 lines.") {
		t.Error("macos/Approver/.swiftlint.yml header does not state file length 813 lines to match file_length: 813")
	}
	if strings.Contains(lint, "805") {
		t.Error("macos/Approver/.swiftlint.yml still mentions the stale 805-line figure")
	}

	for _, rel := range []string{
		"../../Makefile",
		"../../.github/workflows/verify.yml",
		"approver_ci_test.go",
	} {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "seven window tests") {
			t.Errorf("%s still says \"seven window tests\"", rel)
		}
	}
}
