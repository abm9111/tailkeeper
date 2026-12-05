package workflows

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestTheApproverAcceptanceRunbookIsCommitted holds the runbook task 10 adds:
// docs/approver-acceptance.md exists, names every acceptance probe, marks the
// S3 rows as S3, and names no identifier-shaped value and no home path other
// than the profile directory. A runbook that named the Team ID, an identity
// or a private path would put an owner-held value into the repository.
func TestTheApproverAcceptanceRunbookIsCommitted(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal("docs/approver-acceptance.md is missing: the owner has no runbook for the signed build")
	}
	doc := string(data)
	for _, probe := range []string{
		"keychain", "keys", "sign-p", "sign-b", "either", "no-second-sheet",
		"biometric-only", "exists-uiskip", "clamshell", "popup", "cleanup",
		"cancel-sheet",
	} {
		if !strings.Contains(doc, "`"+probe+"`") {
			t.Errorf("the runbook does not name the acceptance probe %s", probe)
		}
	}
	if strings.Count(doc, "| S3") < 4 {
		t.Error("the runbook does not mark the manual items that need Go's setup side as S3")
	}
	if !strings.Contains(doc, "not available on this Mac") {
		t.Error("the runbook does not say which hardware rows stay open")
	}
	if identifier := regexp.MustCompile(`\b[A-Z0-9]{10,}\b`).FindString(doc); identifier != "" {
		t.Errorf("the runbook spells an identifier-shaped value: %s", identifier)
	}
	for _, home := range regexp.MustCompile(`~/[^ )`+"`"+`]+`).FindAllString(doc, -1) {
		if !strings.HasPrefix(home, "~/Library/Developer/tailkeeper") {
			t.Errorf("the runbook names a home path the profile directory is not: %s", home)
		}
	}
}

// TestTheDocsMarkSliceTwoB holds the status the docs must state once slice 2b
// has landed: the design paragraph says S2b landed and S3 open, the threat
// model says the helper's own review popup is not a boundary and names the
// runbook, and the changelog carries the unreleased 2b bullet.
func TestTheDocsMarkSliceTwoB(t *testing.T) {
	design, err := os.ReadFile("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(design)
	if !strings.Contains(doc, "**Touch ID approver: S1, S2a and S2b landed; S3 open.**") {
		t.Error("design.md does not say S2b landed and S3 open")
	}
	if strings.Contains(doc, "**Touch ID approver: S1 and S2a landed; S2b and S3 open.**") {
		t.Error("design.md still says S2b is open")
	}
	threat, err := os.ReadFile("../../docs/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	tdoc := string(threat)
	if !strings.Contains(tdoc, "review popup is not a boundary") {
		t.Error("threat-model.md does not say the review popup is not a boundary")
	}
	if !strings.Contains(tdoc, "docs/approver-acceptance.md") {
		t.Error("threat-model.md does not name the acceptance runbook")
	}
	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(changelog),
		"- Touch ID approver: review popup, settings and Remove, setup, and the macOS app (owner-built; not yet wired into tailkeeper).") {
		t.Error("CHANGELOG.md has no unreleased bullet for the slice 2b app")
	}
}

// TestTheRunbookCommandsWorkAsWritten holds the runbook's fix round
// (review 3, I5 and the task 18 rows): the profile path is quoted $HOME, not
// a tilde in quotes (a quoted tilde never expands and the build dies after a
// full universal build), the release check is named on both the build and
// the notarise step, the build folders are the ones task 17 introduced, the
// expected statuses are listed per Mac kind instead of contradicting the
// rule that a failing probe stops the release, the rows that need Go's setup
// side are marked S3, and the new rows — a real click into the popup, paste
// in setup, and the two-tailnet Remove and epoch swap — are present. The
// second fix round (review 4, D-I3 and D-I4) adds: the two-tailnet rows 4b
// and 4c are among the S3 rows, because nothing in slice 2b can set up a
// second tailnet (setup runs only from Go and refuses while configured); the
// cancel-sheet probe is named with what it proves; and the failing probe's
// line is described as `<probe>: fail (status N)`.
func TestTheRunbookCommandsWorkAsWritten(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	if !strings.Contains(doc, "APPROVER_PROFILE=\"$HOME/Library/Developer/tailkeeper/<profile file>\" \\\n\tmake approver-app") {
		t.Error("the runbook's first command does not set APPROVER_PROFILE with a quoted $HOME on make approver-app")
	}
	if strings.Contains(doc, "\"~/") || strings.Contains(doc, "=\"~/") {
		t.Error("the runbook quotes a tilde path: a quoted tilde never expands and the command fails after the build")
	}
	if !strings.Contains(doc, `bash macos/Approver/scripts/notarize.sh "macos/Approver/build/release/tailkeeper Approver.app"`) {
		t.Error("the runbook does not notarise the bundle from build/release")
	}
	if !strings.Contains(doc, "check-bundle.sh --release") {
		t.Error("the runbook does not name the release check that runs on the owner's bundle")
	}
	if !strings.Contains(doc, "macos/Approver/build/acceptance/tailkeeper Approver.app") {
		t.Error("the runbook does not take the probe build from build/acceptance")
	}
	for _, want := range []string{"-25293", "stops the release"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the runbook does not say %q when listing the expected statuses per Mac kind", want)
		}
	}
	if strings.Count(doc, "| S3") < 6 {
		t.Error("the runbook does not mark the rows that need Go's setup side as S3, including the two-tailnet rows 4b and 4c")
	}
	if !strings.Contains(doc, "<probe>: fail (status N)") {
		t.Error("the runbook does not describe the fail (status N) form a failing probe prints")
	}
	if !strings.Contains(doc, "`cancel-sheet`") {
		t.Error("the runbook does not name the cancel-sheet probe in the probe table")
	}
	lower := strings.ToLower(doc)
	for _, want := range []string{
		"a real click",
		"paste works in setup",
		"two tailnets",
		"epoch swap",
	} {
		if !strings.Contains(lower, want) {
			t.Errorf("the runbook does not name the manual row %q", want)
		}
	}
}

// TestTheRemoveRunbookRowWaitsForAConfiguredHelper holds review 5's last
// runbook finding (D-I4 row 4): the Remove row is marked S3 like rows 4b and
// 4c, because Remove needs a configured helper and only Go's setup configures
// one — slice 2b has no way to reach a configured helper to Remove from.
func TestTheRemoveRunbookRowWaitsForAConfiguredHelper(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	if !strings.Contains(doc, "Remove keeps the tombstone | S3") {
		t.Error("the runbook's Remove row (item 4) is not marked S3")
	}
	if !strings.Contains(doc, "needs a configured helper") {
		t.Error("the runbook's Remove row does not say why it waits for S3: only Go's setup makes a configured helper")
	}
}

// TestAgentsNeverRunTheOwnerSigningSteps holds the AGENTS.md line the fix
// round adds (review 3, M7): the signed build, the non-ad-hoc build script
// and notarise.sh use the Developer ID certificate and the notary
// credential, and agents never run them.
func TestAgentsNeverRunTheOwnerSigningSteps(t *testing.T) {
	data, err := os.ReadFile("../../AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{"make approver-app", "--adhoc", "notarize.sh", "Developer ID", "agents never run them"} {
		if !strings.Contains(doc, want) {
			t.Errorf("AGENTS.md does not say %q about the owner's signing steps", want)
		}
	}
}

// TestTheThreatModelNamesTheSessionAndEpochLimits holds the limits the fix
// round states (review 1 M-10, M-5 and I-2, review 3): one session at a time
// per Mac with the budget running across processes, an approval past its
// sheet still holding credentials in memory while Remove runs, the older
// group a skipped epoch leaves behind, and the scope check that stays
// unverified until S3 probes the live token endpoint.
func TestTheThreatModelNamesTheSessionAndEpochLimits(t *testing.T) {
	data, err := os.ReadFile("../../docs/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{
		"one session at a time per Mac",
		"across processes",
		"credentials in memory while Remove runs",
		"skipped epoch",
		"unverified until S3",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("threat-model.md does not say %q", want)
		}
	}
}

// TestTheFinalRunbookRowsAndAgentGateLinesMatchTheSlice holds the final
// round's doc fixes (final review F3 M-7, final review F2 I-1 and I-2): the
// runbook says its build commands run from the repository root, the notarise
// command names the notary profile, manual item 3 uses the sign-p probe for
// the real system sheet, the popup row states the no-click 1.5 s enable and
// shows both of its expected lines, a manual row covers ⌘Q in the popup
// (the helper answers it as a deny), and AGENTS.md's gate names the helper
// scripts actionlint checks and the ad-hoc bundle check the macOS gate runs.
func TestTheFinalRunbookRowsAndAgentGateLinesMatchTheSlice(t *testing.T) {
	runbook, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(runbook)
	if !strings.Contains(doc, "Run every command in this section from the repository root.") {
		t.Error("the runbook does not say its build commands run from the repository root")
	}
	if !strings.Contains(doc, "APPROVER_NOTARY_PROFILE=\"<notary profile name>\" \\\n\tbash macos/Approver/scripts/notarize.sh") {
		t.Error("the runbook's notarise command does not set APPROVER_NOTARY_PROFILE")
	}
	if !strings.Contains(doc, "against `sign-p` for the real system sheet") {
		t.Error("the runbook's item 3 does not use the sign-p probe for the real system sheet")
	}
	if !strings.Contains(doc, "Approve enables 1.5 s after the popup appears, with no click, even when another app was in front") {
		t.Error("the runbook's popup row does not state the no-click 1.5 s enable")
	}
	if !strings.Contains(doc, "`popup: denied` then `popup: ok`") {
		t.Error("the runbook's popup row does not show both expected lines")
	}
	if !strings.Contains(doc, "⌘Q while the popup is up answers deny") {
		t.Error("the runbook has no row for ⌘Q in the popup")
	}
	agents, err := os.ReadFile("../../AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	adoc := string(agents)
	if !strings.Contains(adoc, "and, with shellcheck, `scripts/` and `macos/Approver/scripts/`") {
		t.Error("AGENTS.md does not say make actionlint covers macos/Approver/scripts too")
	}
	if !strings.Contains(adoc, "`make swift-test`, `make swift-lint` and `make approver-app-check`") {
		t.Error("AGENTS.md's macOS gate does not list make approver-app-check")
	}
}

// TestTheDesignNamesTheHelperTargetsAsTheyAre holds the design paragraph's
// fix (review 3, M4): the helper is no longer "two SwiftPM targets"; the
// paragraph names the five libraries and the executable the package builds
// now.
func TestTheDesignNamesTheHelperTargetsAsTheyAre(t *testing.T) {
	data, err := os.ReadFile("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	if strings.Contains(doc, "The macOS helper is two SwiftPM targets") {
		t.Error("design.md still says the helper is two SwiftPM targets")
	}
	for _, want := range []string{"ApproverCore", "ApproverPlatform", "ApproverUI", "ApproverHost", "ApproverApp", "`approver` executable"} {
		if !strings.Contains(doc, want) {
			t.Errorf("design.md does not name the helper target %s", want)
		}
	}
}

// TestTheRunbookStatesOneTailnetPerMacInSliceTwoB holds agy review M-3: in
// slice 2b SetupSession refuses while configured and Remove deletes every
// stored tailnet secret, so the helper holds one tailnet per Mac and rows 4b
// and 4c must say so instead of claiming Go's setup session alone enrols a
// second tailnet against the 2b helper; whether S3 enrols a second tailnet is
// S3's decision.
func TestTheRunbookStatesOneTailnetPerMacInSliceTwoB(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, rowPrefix := range []string{"| 4b |", "| 4c |"} {
		var row string
		for _, line := range strings.Split(doc, "\n") {
			if strings.HasPrefix(line, rowPrefix) {
				row = line
				break
			}
		}
		if row == "" {
			t.Fatalf("the runbook has no %s row", rowPrefix)
		}
		for _, want := range []string{
			"| S3:",
			"one tailnet per Mac",
			"setup refuses while configured",
			"Remove removes every tailnet",
			"whether S3 enrols a second tailnet is S3's decision",
		} {
			if !strings.Contains(row, want) {
				t.Errorf("row %s does not state %q", rowPrefix, want)
			}
		}
	}
	for _, stale := range []string{
		"a second tailnet's client can only be set up from Go's setup session",
		"with two tailnets set up, Remove runs in slice 2b",
	} {
		if strings.Contains(doc, stale) {
			t.Errorf("the runbook still carries the stale two-tailnet claim %q", stale)
		}
	}
}
