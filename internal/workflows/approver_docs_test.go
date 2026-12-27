package workflows

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestTheApproverAcceptanceRunbookIsCommitted holds the runbook task 10 adds:
// docs/approver-acceptance.md exists, names every acceptance probe, marks no
// manual row as S3 (every row is runnable since slice 3a), and names no
// identifier-shaped value and no home path other than the profile directory. A runbook that named the Team ID, an identity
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
	if strings.Contains(doc, "| S3") {
		t.Error("the runbook still marks a manual item as S3, although slice 3a made every row runnable")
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

// TestTheDocsMarkSliceThreeA holds the status the docs must state once slice 3a
// has landed: the design paragraph says S3a landed and S3b open, the threat
// model says the helper's own review popup is not a boundary and names the
// runbook, and the changelog carries the unreleased 2b and 3a bullets.
func TestTheDocsMarkSliceThreeA(t *testing.T) {
	design, err := os.ReadFile("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(design)
	if !strings.Contains(doc, "**Touch ID approver: S1, S2a, S2b and S3a landed; S3b open.**") {
		t.Error("design.md does not say S3a landed and S3b open")
	}
	if strings.Contains(doc, "**Touch ID approver: S1, S2a and S2b landed; S3 open.**") {
		t.Error("design.md still says S3 is open as a whole")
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
	if !strings.Contains(string(changelog), "- Touch ID approver, slice 3a: the Touch ID path works end to end on macOS.") {
		t.Error("CHANGELOG.md has no unreleased bullet for slice 3a")
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	rdoc := string(readme)
	if strings.Contains(rdoc, "and S3, the Go↔helper session that makes it usable, is open, so nothing of it ships yet") {
		t.Error("README.md still says S3 is open as a whole and nothing of it ships yet")
	}
	if !strings.Contains(rdoc, "slices S1, S2a, S2b and S3a have landed") {
		t.Error("README.md does not say slices S1, S2a, S2b and S3a have landed")
	}
	if !strings.Contains(rdoc, "Slice S3b (bundling the app in the macOS `.mcpb`, extra popup fields with the audit cross-check, the policy ETag, and ledger pruning) remains open.") {
		t.Error("README.md does not name S3b as open")
	}
}

// TestTheRunbookCommandsWorkAsWritten holds the runbook's fix round
// (review 3, I5 and the task 18 rows): the profile path is quoted $HOME, not
// a tilde in quotes (a quoted tilde never expands and the build dies after a
// full universal build), the release check is named on both the build and
// the notarise step, the build folders are the ones task 17 introduced, the
// expected statuses are listed per Mac kind instead of contradicting the
// rule that a failing probe stops the release, and the new rows — a real
// click into the popup, paste in setup, and the epoch swap — are present.
// The second fix round (review 4, D-I3 and D-I4) adds: the cancel-sheet probe
// is named with what it proves, and the failing probe's line is described as
// `<probe>: fail (status N)`. Slice 3a made every row runnable, so no row is
// marked S3 and the two-tailnet rows 4b and 4c are gone.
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
	if strings.Contains(doc, "| S3") {
		t.Error("the runbook still marks a row as S3, although slice 3a made every row runnable")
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
		"epoch swap",
	} {
		if !strings.Contains(lower, want) {
			t.Errorf("the runbook does not name the manual row %q", want)
		}
	}
}

// TestTheRemoveRunbookRowWaitsForAConfiguredHelper holds review 5's last
// runbook finding (D-I4 row 4): the Remove row says that Remove needs a
// configured helper and that row 1 makes one. Since slice 3a it is no longer
// marked S3, because Go's setup can configure the helper.
func TestTheRemoveRunbookRowWaitsForAConfiguredHelper(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	if strings.Contains(doc, "Remove keeps the tombstone | S3") {
		t.Error("the runbook's Remove row (item 4) is still marked S3")
	}
	if !strings.Contains(doc, "needs a configured helper") {
		t.Error("the runbook's Remove row does not say why it waits for row 1: Remove needs a configured helper")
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

// TestTheRunbookStatesOneTailnetPerMacInSliceTwoB holds agy review M-3: the
// helper holds one tailnet per Mac, because SetupSession refuses while
// configured and Remove deletes every stored tailnet secret, so the runbook
// says so and carries none of the stale claims that Go's setup session alone
// enrols a second tailnet. Rows 4b and 4c are gone (TestTheRunbookDropsTheTwoTailnetRows).
func TestTheRunbookStatesOneTailnetPerMacInSliceTwoB(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{
		"one tailnet per Mac",
		"setup refuses while configured",
		"Remove removes every tailnet",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the runbook does not state %q", want)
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

// runbookRow is the line of the runbook's manual table that starts with the item
// number, or "" when there is none.
func runbookRow(doc, item string) string {
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "| "+item+" |") {
			return line
		}
	}
	return ""
}

// TestTheRunbookDropsTheTwoTailnetRows holds the owner's ruling of 2026-12-05: one
// tailnet per Mac stays, so rows 4b and 4c are dropped, not deferred, and the runbook says so.
func TestTheRunbookDropsTheTwoTailnetRows(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, item := range []string{"4b", "4c"} {
		if row := runbookRow(doc, item); row != "" {
			t.Errorf("the runbook still has row %s: %.80s", item, row)
		}
	}
	if strings.Contains(strings.ToLower(doc), "two tailnets, then") {
		t.Error("the runbook still has a step that sets up two tailnets")
	}
	if !strings.Contains(doc, "dropped, not deferred") {
		t.Error("the runbook does not say that the two-tailnet rows are dropped, not deferred")
	}
}

// TestTheRunbookRowsAreRunnableAndNameWhatThisMacCannotShow holds slice 3a's runbook:
// rows 1, 3c, 4, 5, 6 and 7 are runnable and carry no S3 mark, the rows that need a
// fingerprint say that the Touch ID half is not available on this Mac, and the new rows
// (5b, 8, 9, 10 and 11) say what they check.
func TestTheRunbookRowsAreRunnableAndNameWhatThisMacCannotShow(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, item := range []string{"1", "3c", "4", "5", "6", "7"} {
		row := runbookRow(doc, item)
		if row == "" {
			t.Errorf("the runbook has no row %s", item)
			continue
		}
		status := row[strings.LastIndex(row, " | ")+3:]
		if strings.HasPrefix(status, "S3") || !strings.Contains(status, "Runnable") {
			t.Errorf("row %s is not marked runnable: %.100s", item, status)
		}
	}
	for _, item := range []string{"1", "5b", "7", "9"} {
		if row := runbookRow(doc, item); !strings.Contains(row, "not available on this Mac") {
			t.Errorf("row %s does not say that its Touch ID half is not available on this Mac", item)
		}
	}
	if !strings.Contains(doc, "Touch ID rows stay not available on this Mac") {
		t.Error("the runbook does not say that the Touch ID rows stay not available on this Mac")
	}
	for item, wants := range map[string][]string{
		"5b": {"`approval_pending`", "cancel"},
		"8":  {"not_configured", "public keys"},
		"9":  {"passwordAsPresence", "presence_unavailable"},
		"10": {"ad-hoc", "approval_denied"},
		"11": {"behind other windows"},
	} {
		row := runbookRow(doc, item)
		if row == "" {
			t.Errorf("the runbook has no row %s", item)
		}
		for _, want := range wants {
			if !strings.Contains(row, want) {
				t.Errorf("row %s does not say %q", item, want)
			}
		}
	}
}

// TestDesignStatesTheCorrectedHandshake holds the handshake S3a ruled (C4): Go writes its
// hello and tolerates a peer that has already closed, then reads one frame that is the
// helper's hello or its busy result, and the helper's keys follow its hello answer. The
// sentence that S3 reads the first frame before it writes its hello is gone.
func TestDesignStatesTheCorrectedHandshake(t *testing.T) {
	data, err := os.ReadFile("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{
		"Go writes its hello, tolerating a peer that has already closed, then reads one frame that is the helper's hello or its busy result; reading first would deadlock a helper that is not busy",
		"After its hello answer the helper sends its public keys from its saved state, and Go compares their hash with the pinned `keySetHash` before it sends the plan",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("design.md does not say %q", want)
		}
	}
	if strings.Contains(doc, "so S3 reads the first frame before it writes its hello") {
		t.Error("design.md still says that Go reads the first frame before it writes its hello")
	}
}

// TestTheDesignHasTheTouchIDRowAndTheApprovalPendingBullet holds the design's approver table
// and its asynchronous-approval section after S3a: the touchid row, the approval_pending
// bullet with the final deny, the cancel rules and the setup tool beside plan control.
func TestTheDesignHasTheTouchIDRowAndTheApprovalPendingBullet(t *testing.T) {
	data, err := os.ReadFile("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{
		"| `touchid` | macOS only.",
		"`plan_apply` over MCP returns `{planId, status: \"approval_pending\", results: [], message}` after at most 30 s",
		"A person's deny is final (§8.1): the plan is marked `denied`",
		"A cancel after `approval_pending` was returned has no request to cancel",
		"`setup_writes` (macOS only, `core` and `full`",
		"Slice S3a adds the `approver` row",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("design.md does not say %q", want)
		}
	}
}

// TestTheThreatModelNamesThePinAndTheOrphanWindow holds what S3a adds to the threat model:
// the pin lives in the configuration and the helper's keys are compared on every approval, the
// Team ID is trusted on first use, an agent that never polls leaves a window open until the
// helper's bound, a cancel after approval_pending has nothing to cancel, and a denial is
// final. The three statements that were true before S3a are gone.
func TestTheThreatModelNamesThePinAndTheOrphanWindow(t *testing.T) {
	data, err := os.ReadFile("../../docs/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{
		"The pin lives in the configuration",
		"Same-user code can edit it",
		"The helper's keys are compared on every approval",
		"The Team ID is trusted on first use",
		"An agent that never polls leaves a popup open until the helper's 15-minute bound",
		"An MCP cancel after `approval_pending` has no request to cancel",
		"A denial is final for the plan",
		"`approval_denied`",
		"capped at 64 characters",
		"before it writes a byte",
		"travel under their own names",
		"until the owner runs Remove in its settings window",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("threat-model.md does not say %q", want)
		}
	}
	for _, stale := range []string{
		"Go's plan tags have no length cap until S3",
		"all three travel as `not_configured`",
		"once S3 wires the launcher",
	} {
		if strings.Contains(doc, stale) {
			t.Errorf("threat-model.md still says %q", stale)
		}
	}
}

// TestTheDocsRecordWhatTheFixRoundDecided holds what the plan review's fix round decided and
// the docs must say (reviews R1-4, R2-5, R3-02 and R3-05, and the outcome rules of tasks 21
// and 23): the table of what each end of a Touch ID approval does to the plan, the rule
// that only the opening call or the closing server cancels a window, the descriptors a
// parent can leak to the helper, the opt-in row's read of the audit log, re-planning after
// a deny, the four test-only setters, the older helper and the corpus edition. The design
// no longer promises that an identical request returns the denied plan.
func TestTheDocsRecordWhatTheFixRoundDecided(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	design := read("../../docs/design.md")
	for _, want := range []string{
		"**What the Touch ID route does with each end of an approval (S3a).**",
		"A plan whose claim is *kept* is used",
		"a kill switch turned on or an expiry reached while the person was answering cannot turn a write that landed into `outcome_unknown`",
		"a cancel the helper did not answer within ten seconds",
		"A call that joined an open window (a second `plan_apply`, or a second `setup_writes`) never cancels",
		"After the opening call has answered `approval_pending`, no call can cancel the window",
		"A plan's ID holds the second it was created",
		"The `approver opt-in` row reads the newest 200 lines of the audit log",
		"`audit.Tail` scans the whole log from its start",
		"**Older helpers and the corpus.**",
		"The conformance corpus that Go and the helper's parser both check is at edition 9",
	} {
		if !strings.Contains(design, want) {
			t.Errorf("design.md does not say %q", want)
		}
	}
	for _, row := range []string{
		"| `applied` or `precondition_failed`, with the signature verified",
		"| `failed` with a signature or a key class, verified, with a 4xx status |",
		"| a write outcome whose signature does not verify",
		"| `failed` with no signature and no key class |",
		"| `denied` after the plan was sent |",
		"| `denied` before the plan was sent |",
		"| `refused` |",
		"| `not_run` with a signature or a key class |",
		"| `not_run` after Go's cancel |",
		"| `not_run` with none of those |",
		"| an error before the approve frame was written whole |",
		"| an error, a closed channel or an expired wait after the plan was sent, including",
	} {
		if !strings.Contains(design, row) {
			t.Errorf("design.md's outcome table has no row that starts %q", row)
		}
	}
	if strings.Contains(design, "an identical request returns the denied plan for the rest of its TTL instead of prompting again") {
		t.Error("design.md still promises that an identical request returns the denied plan")
	}
	threat := read("../../docs/threat-model.md")
	for _, want := range []string{
		"A parent descriptor without close-on-exec can reach the helper",
		"closes every descriptor above 3",
		"reads the last 200 lines of the audit log",
		"the whole log is still read",
		"After a deny, the same change can be planned again as a new plan",
		"Four test-only setters sit in internal packages of the release binary",
		"`app.SetTouchIDSupported`, `app.SetTeamIDReader`, `doctor.SetTouchIDSupported` and `doctor.SetBundleCheck`",
		"What releases a plan and what keeps it",
		"A helper built before S3a sends no public keys at all",
		"The setup policy check is exact, transitive and fail-closed",
		"The write tools and `plan_apply` count the Touch ID route only when `gate.approver` is pinned",
	} {
		if !strings.Contains(threat, want) {
			t.Errorf("threat-model.md does not say %q", want)
		}
	}
	if !strings.Contains(read("../../CHANGELOG.md"), "- Touch ID approver, slice 3a, after the plan review:") {
		t.Error("CHANGELOG.md has no unreleased bullet for the slice 3a fix round")
	}
}
