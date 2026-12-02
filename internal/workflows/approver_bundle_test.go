package workflows

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approver"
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
// the pinned SwiftLint and print its version (B10; edited in the final fix
// round — the install is now the checksum-pinned portable release, no longer
// brew, per VIGIL INFRA-001), run the lint ratchet, and build the ad-hoc
// bundle and run check-bundle.sh on it, each gated to the macOS leg of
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
		if strings.Contains(s.Run, "portable_swiftlint.zip") && strings.Contains(s.Run, "shasum -a 256 -c") {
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
		t.Fatal("the macOS leg never installs the checksum-pinned SwiftLint and prints its version: the ratchet's judge is unknown in CI")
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

// TestTheApproverBundleTargetsExist holds the Makefile side of B11 and of
// review 3 I1 and I2: the owner's signed target runs the build script and
// then the release check, never the acceptance variant; the CI target builds
// the ad-hoc bundle and checks it, builds the acceptance variant, and runs
// the negative controls in check-bundle-test.sh over both bundles — the
// acceptance refusal moved into the control script in the final fix round
// (F3 I-2), so the target hands over both bundle paths and the controls
// require the refusal; the actionlint target shellchecks the helper's
// scripts like the repository's own.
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
	ownerJoined := strings.Join(owner, "\n")
	if !strings.Contains(ownerJoined, "bash macos/Approver/scripts/build-app.sh") {
		t.Error("approver-app does not run macos/Approver/scripts/build-app.sh")
	}
	if !strings.Contains(ownerJoined, `bash macos/Approver/scripts/check-bundle.sh --release "macos/Approver/build/release/tailkeeper Approver.app"`) {
		t.Error("approver-app does not run check-bundle.sh --release on the bundle it builds: the owner's release bundle is never checked")
	}
	if strings.Contains(ownerJoined, "--acceptance") {
		t.Error("approver-app builds the acceptance variant; a key-creating probe bundle must never come out of the owner's target")
	}
	check := approverTargetBody(makefile, "approver-app-check")
	if len(check) == 0 {
		t.Fatal("the Makefile has no approver-app-check target: CI has nothing to run")
	}
	checkJoined := strings.Join(check, "\n")
	if !strings.Contains(checkJoined, "bash macos/Approver/scripts/build-app.sh --adhoc") ||
		!strings.Contains(checkJoined, `bash macos/Approver/scripts/check-bundle.sh --adhoc "macos/Approver/build/adhoc/tailkeeper Approver.app"`) {
		t.Error(`approver-app-check does not build the ad-hoc bundle and check it at build/adhoc/tailkeeper Approver.app`)
	}
	if !strings.Contains(checkJoined, "bash macos/Approver/scripts/build-app.sh --adhoc --acceptance") {
		t.Error("approver-app-check never compiles the acceptance probes: an API change breaks the owner's probe build silently in CI")
	}
	if !strings.Contains(checkJoined, `bash macos/Approver/scripts/check-bundle-test.sh "macos/Approver/build/adhoc/tailkeeper Approver.app" "macos/Approver/build/acceptance/tailkeeper Approver.app"`) {
		t.Error("approver-app-check never runs check-bundle-test.sh over both bundles: CI feeds check-bundle.sh no bad bundle, so its negatives are unproven")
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

// TestTheApproverScriptsFailClosed holds the shape of the scripts B11 adds:
// each is a bash script that fails closed from its first line, the build
// script knows both signing modes and the acceptance build, and the check
// script checks the identifier, the executable, the exact entitlement key
// set (which is what refuses get-task-allow), the values the sandbox needs,
// and the access groups.
func TestTheApproverScriptsFailClosed(t *testing.T) {
	for _, name := range []string{"build-app.sh", "notarize.sh", "check-bundle.sh", "epoch.sh", "check-bundle-test.sh"} {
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
		if strings.Contains(text, "set -x") || strings.Contains(text, "bash -x") {
			t.Errorf("%s traces its own execution: the arguments it prints include the profile path", name)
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
		"keychain-access-groups",
		"com.apple.security.app-sandbox is not true",
		"com.apple.security.network.client is not true",
		"does not pair the team with dev.shadow.tailkeeper.approver",
		"com.apple.developer.team-identifier",
		"--adhoc",
		"--release",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("check-bundle.sh does not check %s", want)
		}
	}
}

// TestTheApproverEntitlementsAreTheS0Shape holds the entitlement template and
// the check against the shape the S0 spike proved and every signed profile on
// this estate carries (review 3, C1): the five golden keys, the team-prefixed
// application identifier, and the keychain groups key spelled without the
// com.apple.security prefix no profile uses. Both sides must name the same
// list, so a template edit cannot drift away from what the check enforces.
func TestTheApproverEntitlementsAreTheS0Shape(t *testing.T) {
	data, err := os.ReadFile("../../macos/Approver/app/approver.entitlements.in")
	if err != nil {
		t.Fatal(err)
	}
	template := string(data)
	golden := []string{
		"com.apple.security.app-sandbox",
		"com.apple.security.network.client",
		"com.apple.application-identifier",
		"com.apple.developer.team-identifier",
		"keychain-access-groups",
	}
	var keys []string
	for _, m := range regexp.MustCompile(`<key>([^<]*)</key>`).FindAllStringSubmatch(template, -1) {
		keys = append(keys, m[1])
	}
	want := slices.Clone(golden)
	slices.Sort(keys)
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Errorf("the entitlements template carries keys %v, want exactly the five S0-proven names %v", keys, want)
	}
	if !strings.Contains(template, "<string>@TEAM@.dev.shadow.tailkeeper.approver</string>") {
		t.Error("the application identifier is not the team-prefixed value the S0 spike proved")
	}
	if strings.Contains(template, "com.apple.security.keychain-access-groups") {
		t.Error("the template spells the keychain groups key with the com.apple.security prefix no profile on this estate carries")
	}
	scriptData, err := os.ReadFile("../../macos/Approver/scripts/check-bundle.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(scriptData)
	for _, name := range golden {
		line := regexp.MustCompile(`(?m)^\t` + regexp.QuoteMeta(name) + `( \\| \| sort\)$)`)
		if !line.MatchString(script) {
			t.Errorf("check-bundle.sh does not hold %s as its own golden-list line", name)
		}
	}
	if strings.Contains(script, "com.apple.security.keychain-access-groups") {
		t.Error("check-bundle.sh still knows the com.apple.security spelling of the keychain groups key")
	}
}

// TestTheGoAndSwiftSecurityEpochsAgreeThroughOneSource holds the one-epoch
// rule (review 1 I-3 and review 3 I7): the Go binary's and the helper's
// security epochs are the same number, the scripts take the epoch from the
// Swift constant through epoch.sh instead of carrying their own copy, and
// epoch.sh derives the groups the way the Swift side does — only e1 at
// epoch 1, eN and eN-1 above it, never two back.
func TestTheGoAndSwiftSecurityEpochsAgreeThroughOneSource(t *testing.T) {
	goData, err := os.ReadFile("../../internal/approver/approver.go")
	if err != nil {
		t.Fatal(err)
	}
	goEpoch := regexp.MustCompile(`(?m)^const SecurityEpoch = ([0-9]+)$`).FindStringSubmatch(string(goData))
	if goEpoch == nil {
		t.Fatal("internal/approver/approver.go has no const SecurityEpoch line")
	}
	swiftData, err := os.ReadFile("../../macos/Approver/Sources/ApproverCore/Ledger.swift")
	if err != nil {
		t.Fatal(err)
	}
	swiftEpoch := regexp.MustCompile(`(?m)^public let securityEpoch = ([0-9]+)$`).FindStringSubmatch(string(swiftData))
	if swiftEpoch == nil {
		t.Fatal("Ledger.swift has no public let securityEpoch line")
	}
	if goEpoch[1] != swiftEpoch[1] {
		t.Errorf("the Go security epoch is %s and the Swift one is %s: a downgrade check would compare different epochs", goEpoch[1], swiftEpoch[1])
	}
	epochSh, err := os.ReadFile("../../macos/Approver/scripts/epoch.sh")
	if err != nil {
		t.Fatalf("macos/Approver/scripts/epoch.sh is missing: the scripts read the epoch from nowhere: %v", err)
	}
	epoch := string(epochSh)
	for _, want := range []string{"securityEpoch", "Ledger.swift", "approver_epoch_groups"} {
		if !strings.Contains(epoch, want) {
			t.Errorf("epoch.sh does not mention %s", want)
		}
	}
	for _, name := range []string{"build-app.sh", "check-bundle.sh"} {
		data, err := os.ReadFile("../../macos/Approver/scripts/" + name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.Contains(text, "epoch.sh") || !strings.Contains(text, "approver_epoch_groups") {
			t.Errorf("%s does not take its groups from epoch.sh", name)
		}
		if regexp.MustCompile(`(?m)^epoch=`).MatchString(text) {
			t.Errorf("%s sets its own epoch: a bump in Ledger.swift would leave it behind", name)
		}
	}
}

// TestTheSignedBuildChecksProfileKeysAsAppleWritesThem holds review 4 D-C2
// and N-3: build-app.sh reads the profile's entitlement keys the way Apple
// writes them — the dotted key names escaped in the plutil key paths, the
// keychain groups read as an array and matched against the team by prefix —
// instead of grepping the whole profile, where the application identifier
// alone satisfies the check; and check-bundle-test.sh proves it with a
// stub-profile run of the owner build (a good profile builds and renders
// exactly the S0 key list, a wrong application identifier refuses, groups of
// another team refuse) and with faked codesign displays for the release-mode
// branches (an Authority other than Developer ID Application refuses, and a
// Mach-O outside Contents/MacOS refuses).
func TestTheSignedBuildChecksProfileKeysAsAppleWritesThem(t *testing.T) {
	build, err := os.ReadFile("../../macos/Approver/scripts/build-app.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(build)
	for _, want := range []string{
		`'Entitlements.com\.apple\.application-identifier'`,
		`'Entitlements.keychain-access-groups'`,
		`"$team."*)`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("build-app.sh does not read the profile with %s: plutil treats the dots as path separators, so a real-shaped profile fails after the full universal build", want)
		}
	}
	if strings.Contains(text, `grep -q -F "<string>$team."`) {
		t.Error("build-app.sh still greps the whole profile for the team prefix: the application identifier line alone satisfies it, so a profile whose groups belong to another team builds")
	}
	controls, err := os.ReadFile("../../macos/Approver/scripts/check-bundle-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	ctext := string(controls)
	for _, want := range []string{
		"write_stub_profile",
		`bash "$here/build-app.sh" --out`,
		"the profile's application identifier is not the helper's",
		"grants no keychain access group under the team",
		"the rendered entitlements are not exactly the S0 key list",
		"STUB_CODESIGN_DISPLAY",
		"Authority=Software Signing",
		"holds a Mach-O outside Contents/MacOS",
	} {
		if !strings.Contains(ctext, want) {
			t.Errorf("check-bundle-test.sh holds no control naming %s: the owner build's profile checks and the release-mode branches are unproven", want)
		}
	}
}

// TestTheReleaseModeTeamChecksHaveControls holds review 5's surviving plants
// P8-P10: the three release-mode team refusals — an embedded profile whose
// team differs from the entitlement team, the test team ABCDE12345's own
// signature, and a signer whose TeamIdentifier differs from the entitlement
// team — are exercised by faked-display and stub-decoded-profile controls in
// check-bundle-test.sh. Release-only checks that no control can reach fail
// nothing, as the review measured: each control must exist, must expect its
// refusal fragment, and must treat a passing check as a broken control.
func TestTheReleaseModeTeamChecksHaveControls(t *testing.T) {
	data, err := os.ReadFile("../../macos/Approver/scripts/check-bundle-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	controls := string(data)
	for _, control := range [][2]string{
		{"an embedded profile of another team passes the release check", "the embedded profile is for another team"},
		{"a release bundle signed with the test team passes the release check", "the release bundle is signed with the test team identifier"},
		{"a release bundle signed by another team passes the release check", "the signing team is not the entitlement team"},
	} {
		if !strings.Contains(controls, control[0]) {
			t.Errorf("check-bundle-test.sh holds no control dying on %q: the release-mode team check is unproven", control[0])
		}
		if !strings.Contains(controls, control[1]) {
			t.Errorf("check-bundle-test.sh holds no control expecting the refusal %q", control[1])
		}
	}
}

// TestTheOwnerBuildStaysInsideItsLane holds the review 3 findings the owner's
// build and notarise scripts must keep: the build happens in a temporary
// folder the EXIT trap removes with the decoded profile in it (G16), the
// scripts print no team, no profile and no notary profile name (G13, G14),
// notarize.sh refuses to run without its profile name (G15), and the owner's
// Makefile target never builds the acceptance variant (G17).
func TestTheOwnerBuildStaysInsideItsLane(t *testing.T) {
	build, err := os.ReadFile("../../macos/Approver/scripts/build-app.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(build)
	if !strings.Contains(text, "mktemp -d") || !strings.Contains(text, "trap 'rm -rf \"$tmp\"' EXIT") {
		t.Error("build-app.sh does not build in a temporary folder an EXIT trap removes: a failure leaves an unsealed bundle and a decoded profile behind")
	}
	if !strings.Contains(text, `decoded="$tmp/profile.plist"`) {
		t.Error("build-app.sh does not write the decoded profile inside the trapped temporary folder")
	}
	notarize, err := os.ReadFile("../../macos/Approver/scripts/notarize.sh")
	if err != nil {
		t.Fatal(err)
	}
	ntext := string(notarize)
	if !strings.Contains(ntext, `${APPROVER_NOTARY_PROFILE:?`) {
		t.Error("notarize.sh runs without its notary keychain profile name")
	}
	if !strings.Contains(ntext, "check-bundle.sh") {
		t.Error("notarize.sh does not run check-bundle.sh before anything leaves for the notary")
	}
	// The printer check keeps the two commands that write to the terminal:
	// epoch.sh's printf of a group name is the function's return value, not
	// an output.
	printer := regexp.MustCompile(`(?m)^[ \t]*(echo|cat)\b.*\$(\{?team|decoded|\{?profile|APPROVER_PROFILE|APPROVER_NOTARY_PROFILE)`)
	for _, name := range []string{"build-app.sh", "notarize.sh", "check-bundle.sh", "check-bundle-test.sh", "epoch.sh"} {
		data, err := os.ReadFile("../../macos/Approver/scripts/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if printer.MatchString(string(data)) {
			t.Errorf("%s prints a team, a profile or a notary profile value", name)
		}
	}
}

// TestTheReleaseCheckVerifiesTheProfileAndTheDeveloperIDRequirement holds agy
// review M-1: check-bundle.sh --release must verify the embedded provisioning
// profile's application identifier and keychain access groups (matching
// build-app.sh's rules: <team>.* or every epoch group as a whole entry) and
// must run `codesign --verify --strict -R=...` with the full Developer ID
// designated requirement matching approver.HelperRequirement; and
// check-bundle-test.sh must exercise the wildcard pass, a profile for another
// App ID of the same team, a profile omitting the epoch's keychain group, and
// a requirement failure.
func TestTheReleaseCheckVerifiesTheProfileAndTheDeveloperIDRequirement(t *testing.T) {
	wantReq, err := approver.HelperRequirement("ZZZZZZZZZZ", "dev.shadow.tailkeeper.approver")
	if err != nil {
		t.Fatal(err)
	}
	shellReq := strings.ReplaceAll(strings.ReplaceAll(wantReq, `"ZZZZZZZZZZ"`, `\"$team\"`), `"dev.shadow.tailkeeper.approver"`, `\"dev.shadow.tailkeeper.approver\"`)
	wantCodesign := `if ! codesign --verify --strict -R="` + shellReq + `" "$app" >/dev/null 2>&1; then`

	checkData, err := os.ReadFile("../../macos/Approver/scripts/check-bundle.sh")
	if err != nil {
		t.Fatal(err)
	}
	check := string(checkData)
	releaseIdx := strings.Index(check, `if [ "$mode" = release ]; then`)
	if releaseIdx == -1 {
		t.Fatal("check-bundle.sh has no release-mode branch")
	}
	releaseBlock := check[releaseIdx:]
	if !strings.Contains(releaseBlock, wantCodesign) {
		t.Errorf("check-bundle.sh release mode does not verify the Developer ID designated requirement with %s", wantCodesign)
	}
	for _, want := range []string{
		`'Entitlements.com\.apple\.application-identifier'`,
		`'Entitlements.keychain-access-groups'`,
		`[ "$group" = "$team.*" ]`,
		`[ "$granted" = "$wanted" ]`,
		"the embedded profile's application identifier is not the helper's",
		"the embedded profile does not grant every keychain access group this epoch needs",
		"the release signature does not satisfy the Developer ID requirement",
	} {
		if !strings.Contains(releaseBlock, want) {
			t.Errorf("check-bundle.sh release mode does not check %q", want)
		}
	}

	controlsData, err := os.ReadFile("../../macos/Approver/scripts/check-bundle-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	controls := string(controlsData)
	if !strings.Contains(controls, "the release check never verified the Developer ID requirement with codesign -R=") {
		t.Error("check-bundle-test.sh does not assert that the passing release control invoked codesign -R=")
	}
	for _, control := range [][2]string{
		{"a release profile granting the team wildcard does not pass the release check", "a release profile granting the team wildcard passes, as it must"},
		{"an embedded profile for another App ID of the same team passes the release check", "the embedded profile's application identifier is not the helper's"},
		{"an embedded profile omitting the epoch's keychain group passes the release check", "the embedded profile does not grant every keychain access group this epoch needs"},
		{"a release bundle failing the Developer ID requirement passes the release check", "the release signature does not satisfy the Developer ID requirement"},
	} {
		if !strings.Contains(controls, control[0]) || !strings.Contains(controls, control[1]) {
			t.Errorf("check-bundle-test.sh lacks the release control %q -> %q", control[0], control[1])
		}
	}
}
