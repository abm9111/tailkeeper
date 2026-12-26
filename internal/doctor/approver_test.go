package doctor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// testTeamID is the made-up Team ID of a pinned helper; no real one is ever written down.
const testTeamID = "ABCDE12345"

// bundleCall is one question the bundle check was asked.
type bundleCall struct{ path, teamID string }

// withTouchID replaces the two seams of the approver rows for one test: whether this
// system runs the helper, and the bundle check, which here answers result and records what
// it was asked. No test runs codesign or the helper.
func withTouchID(t *testing.T, supported bool, result error) *[]bundleCall {
	t.Helper()
	oldSupported, oldCheck := touchIDSupported, bundleCheck
	var calls []bundleCall
	touchIDSupported = supported
	bundleCheck = func(_ context.Context, path, teamID string) error {
		calls = append(calls, bundleCall{path: path, teamID: teamID})
		return result
	}
	t.Cleanup(func() { touchIDSupported, bundleCheck = oldSupported, oldCheck })
	return &calls
}

// helperApp makes the folder a configured helper sits in and returns its path.
func helperApp(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tailkeeper Approver.app")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// pinnedApprover is a block that setup has finished: the Team ID and the key hash are set.
func pinnedApprover(helper string) *config.Approver {
	return &config.Approver{
		Kind: config.KindTouchID, HelperPath: helper,
		TeamID: testTeamID, KeySetHash: "sha256:" + strings.Repeat("ab", 32),
	}
}

// useApprover puts a Touch ID approver in the fixture's gate.
func (g *gateFixture) useApprover(a *config.Approver) {
	g.a.Loaded.Config.Gate.Approver = a
}

// approverOnly leaves the gate with a Touch ID approver and nothing else that can approve or
// write: no write provider and no signer list.
func (g *gateFixture) approverOnly(a *config.Approver) {
	g.a.Loaded.Config.Gate.AllowedSigners = ""
	g.useApprover(a)
	a2 := g.a.Loaded.Config.Contexts["test"]
	a2.Credentials.Write = nil
	g.a.Loaded.Config.Contexts["test"] = a2
}

// recordApproval writes a write_result the way the executor does, through the app, so the
// rows read the field names a real approval carries.
func recordApproval(t *testing.T, g *gateFixture, approval plan.Approval) {
	t.Helper()
	p := plan.Plan{
		ID: "0123456789ab", Context: "test", TailnetID: apitest.Tailnet, Digest: "d1",
		EffectiveTier: "escalation", Steps: []plan.Step{{Tool: "device_set_tags"}},
	}
	if err := g.a.RecordResult(p, approval, plan.Result{Step: 0, Status: plan.StatusApplied, HTTPStatus: 200}); err != nil {
		t.Fatal(err)
	}
}

// touchApproval is a Touch ID approval, with or without the password-as-presence opt-in.
func touchApproval(passwordAsPresence bool) plan.Approval {
	assurance := "presence"
	if !passwordAsPresence {
		assurance = "session"
	}
	return plan.Approval{Approver: "touchid", Principal: "0011223344556677", Assurance: assurance, PasswordAsPresence: passwordAsPresence}
}

func TestApproverRowIsInfoWhenNotConfigured(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	calls := withTouchID(t, true, nil)
	r := newGateFixture(t).run()
	if c := checkOf(t, r, "approver"); c.Status != Info || !strings.Contains(c.Detail, "not configured") {
		t.Errorf("approver = %+v, want an info row that says it is not configured", c)
	}
	if c := checkOf(t, r, "approver opt-in"); c.Status != NA || !strings.Contains(c.Detail, "no Touch ID approver") {
		t.Errorf("approver opt-in = %+v, want n/a with no approver configured", c)
	}
	if len(*calls) != 0 {
		t.Errorf("the bundle check ran for a gate with no approver: %+v", *calls)
	}
}

func TestApproverRowIsNAOffMac(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	calls := withTouchID(t, false, nil)
	g := newGateFixture(t)
	// The folder is absent on purpose: the platform decides first, and the row never says
	// the helper is missing on a system that could not run it.
	g.useApprover(pinnedApprover(filepath.Join(t.TempDir(), "absent.app")))
	c := checkOf(t, g.run(), "approver")
	if c.Status != NA || !strings.Contains(c.Detail, "the Touch ID approver works on macOS only") {
		t.Errorf("approver = %+v, want n/a naming macOS", c)
	}
	if len(*calls) != 0 {
		t.Errorf("the bundle check ran off macOS: %+v", *calls)
	}
}

func TestApproverRowFailsWhenTheBundleIsMissing(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	file := filepath.Join(t.TempDir(), "tailkeeper Approver.app")
	if err := os.WriteFile(file, []byte("not a bundle\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, path, says string }{
		{"no such path", filepath.Join(t.TempDir(), "tailkeeper Approver.app"), "no helper at"},
		{"a file, not a folder", file, "not a folder"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := withTouchID(t, true, nil)
			g := newGateFixture(t)
			g.useApprover(pinnedApprover(tc.path))
			c := checkOf(t, g.run(), "approver")
			if c.Status != Fail || !strings.Contains(c.Detail, tc.says) {
				t.Errorf("approver = %+v, want a failure that says %q", c, tc.says)
			}
			if !strings.Contains(c.Detail, "tailkeeper Approver.app") || c.Hint == "" {
				t.Errorf("approver = %+v, want the path and a fix", c)
			}
			if len(*calls) != 0 {
				t.Errorf("the bundle check ran for a path that is no folder: %+v", *calls)
			}
		})
	}
}

func TestApproverRowFailsWhenTheBundleCheckFails(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	refusal := tkerr.New(tkerr.ApprovalDenied, "the helper is not signed by team "+testTeamID, "reinstall tailkeeper from the signed release")
	calls := withTouchID(t, true, refusal)
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	c := checkOf(t, g.run(), "approver")
	if c.Status != Fail || !strings.Contains(c.Detail, string(tkerr.ApprovalDenied)) || !strings.Contains(c.Hint, "reinstall") {
		t.Errorf("approver = %+v, want a failure with the code and the fix", c)
	}
	if strings.Contains(c.Detail+c.Hint, testTeamID) {
		t.Errorf("approver = %+v, want the Team ID left out of a failure that quotes it", c)
	}
	if len(*calls) != 1 {
		t.Errorf("the bundle check ran %d times, want once", len(*calls))
	}
}

func TestApproverRowWarnsWithoutAPin(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	calls := withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.useApprover(&config.Approver{Kind: config.KindTouchID, HelperPath: helperApp(t)})
	c := checkOf(t, g.run(), "approver")
	if c.Status != Warn || !strings.Contains(c.Detail+" "+c.Hint, "run setup_writes") {
		t.Errorf("approver = %+v, want a warning that sends the owner to setup_writes", c)
	}
	// Without a Team ID there is no requirement to check the bundle against.
	if len(*calls) != 0 {
		t.Errorf("the bundle check ran with no pinned Team ID: %+v", *calls)
	}
}

func TestApproverRowIsOKWhenPinned(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	calls := withTouchID(t, true, nil)
	g := newGateFixture(t)
	helper := helperApp(t)
	pinned := pinnedApprover(helper)
	g.useApprover(pinned)
	c := checkOf(t, g.run(), "approver")
	if c.Status != OK || c.Detail != "bundle verified; keys pinned" {
		t.Errorf("approver = %+v, want ok with the bundle verified and the keys pinned", c)
	}
	for _, secret := range []string{testTeamID, helper, pinned.KeySetHash} {
		if strings.Contains(c.Detail+c.Hint, secret) {
			t.Errorf("approver = %+v, want %q left out of the row", c, secret)
		}
	}
	if want := []bundleCall{{path: helper, teamID: testTeamID}}; len(*calls) != 1 || (*calls)[0] != want[0] {
		t.Errorf("the bundle check was asked %+v, want %+v", *calls, want)
	}
}

func TestOptInRowReportsTheLastApproval(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	steps := []struct {
		name               string
		passwordAsPresence bool
		says               string
	}{
		{"the opt-in let a password through", true, "password counts as presence on the last approval"},
		{"a later approval did not use it", false, "the last approval used a fingerprint or the session tier"},
		{"the newest one is the one that counts", true, "password counts as presence on the last approval"},
	}
	for _, step := range steps {
		recordApproval(t, g, touchApproval(step.passwordAsPresence))
		c := checkOf(t, g.run(), "approver opt-in")
		if c.Status != Info || !strings.Contains(c.Detail, step.says) {
			t.Errorf("%s: approver opt-in = %+v, want info saying %q", step.name, c, step.says)
		}
	}
}

func TestOptInRowSaysNoApprovalYet(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	if c := checkOf(t, g.run(), "approver opt-in"); c.Status != Info || !strings.Contains(c.Detail, "no approval yet") {
		t.Errorf("approver opt-in = %+v, want info saying there is no approval yet", c)
	}
	// A log that was never written, or removed since, is no approval either, and no error.
	if err := os.Remove(g.a.Audit.Path()); err != nil {
		t.Fatal(err)
	}
	var r Report
	optInCheck(&r, g.a, g.a.Loaded.Config.Gate)
	if c := checkOf(t, r, "approver opt-in"); c.Status != Info || !strings.Contains(c.Detail, "no approval yet") {
		t.Errorf("approver opt-in = %+v, want info saying there is no approval yet for a missing log", c)
	}
}

func TestOptInRowIgnoresSignatureApprovals(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	signature := plan.Approval{Approver: "signature", Principal: "alice", Assurance: "presence"}
	// Only a signature approval: it is not a Touch ID one, so there is none to report.
	recordApproval(t, g, signature)
	if c := checkOf(t, g.run(), "approver opt-in"); c.Status != Info || !strings.Contains(c.Detail, "no approval yet") {
		t.Errorf("approver opt-in = %+v, want a signature approval to be left out", c)
	}
	// Newer lines that are not Touch ID approvals do not hide the one that is: a signature
	// approval, and a result with no approval at all (a denial or a plan that did not run).
	recordApproval(t, g, touchApproval(true))
	recordApproval(t, g, signature)
	recordApproval(t, g, plan.Approval{})
	if c := checkOf(t, g.run(), "approver opt-in"); c.Status != Info || !strings.Contains(c.Detail, "password counts as presence on the last approval") {
		t.Errorf("approver opt-in = %+v, want the Touch ID approval under the newer lines", c)
	}
}

// The row reads the newest 200 lines of the audit log and no more: a log of any size costs
// one pass, and an approval 200 lines back is the oldest one the row can still see.
func TestOptInRowReadsOnlyTheNewestTwoHundredLines(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	filler := func(n int) {
		for i := 0; i < n; i++ {
			if err := g.a.Audit.Append("note", map[string]any{"n": strconv.Itoa(i)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	recordApproval(t, g, touchApproval(true))
	filler(optInLines - 1)
	var r Report
	optInCheck(&r, g.a, g.a.Loaded.Config.Gate)
	if c := checkOf(t, r, "approver opt-in"); !strings.Contains(c.Detail, "password counts as presence") {
		t.Errorf("approver opt-in = %+v, want the approval on the oldest of the 200 lines", c)
	}
	filler(1)
	r = Report{}
	optInCheck(&r, g.a, g.a.Loaded.Config.Gate)
	c := checkOf(t, r, "approver opt-in")
	if c.Status != Info || !strings.Contains(c.Detail, "no approval yet") || !strings.Contains(c.Detail, "200") {
		t.Errorf("approver opt-in = %+v, want no approval yet, in the last 200 lines", c)
	}
}

// A log that cannot be read to its end is unknown, never "no approval yet": the lines
// before the break are the oldest ones, so they cannot stand for the last approval.
func TestOptInRowWarnsWhenTheLogCannotBeRead(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	recordApproval(t, g, touchApproval(true))
	f, err := os.OpenFile(g.a.Audit.Path(), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Repeat("x", 5<<20) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var r Report
	optInCheck(&r, g.a, g.a.Loaded.Config.Gate)
	c := checkOf(t, r, "approver opt-in")
	if c.Status != Warn || !strings.Contains(c.Detail, "cannot be read") || !strings.Contains(c.Hint, "audit verify") {
		t.Errorf("approver opt-in = %+v, want a warning that points at audit verify", c)
	}
	if r.Warned != 1 {
		t.Errorf("Warned = %d, want 1", r.Warned)
	}
}

func TestOptInRowIsNotCheckedWithoutAnOpenLog(t *testing.T) {
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	g.a.Audit = nil
	var r Report
	optInCheck(&r, g.a, g.a.Loaded.Config.Gate)
	if c := checkOf(t, r, "approver opt-in"); c.Status != NA || !strings.Contains(c.Detail, "audit log is not open") {
		t.Errorf("approver opt-in = %+v, want n/a for a log that is not open", c)
	}
}

func TestAnApproverOnlyConfigurationRunsTheGateRows(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.approverOnly(pinnedApprover(helperApp(t)))
	r := g.run()
	plans := OK
	if runtime.GOOS == "windows" {
		plans = Info // no POSIX modes to check
	}
	want := map[string]Status{
		"write credential": OK, "write scopes": Info, "kill switch": OK, "plans directory": plans,
		"approver": OK, "approver opt-in": Info,
	}
	for name, status := range want {
		c := checkOf(t, r, name)
		if c.Status != status || strings.Contains(c.Detail, "skipped") {
			t.Errorf("%s = %+v, want %s and a row that ran", name, c, status)
		}
	}
	if c := checkOf(t, r, "write credential"); !strings.Contains(c.Detail, "held by the Touch ID helper; it never reaches tailkeeper") {
		t.Errorf("write credential = %+v, want the helper to hold it", c)
	}
	if c := checkOf(t, r, "write scopes"); !strings.Contains(c.Detail, "checked by setup") {
		t.Errorf("write scopes = %+v, want it said that setup checks them", c)
	}
}

func TestAnApproverOnlyConfigurationHasNoSSHRows(t *testing.T) {
	// A seam that fails the test: an approver-only gate must not look for OpenSSH at all.
	old := sshVersionFn
	sshVersionFn = func(context.Context, string) (string, error) {
		t.Error("the OpenSSH version was read for a gate with no signer list")
		return "", nil
	}
	t.Cleanup(func() { sshVersionFn = old })
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	// The configured ssh-keygen is gone; a row that looked for it would fail.
	if err := os.Remove(g.a.Loaded.Config.Gate.SSHKeygen); err != nil {
		t.Fatal(err)
	}
	g.approverOnly(pinnedApprover(helperApp(t)))
	r := g.run()
	for _, name := range []string{"ssh-keygen", "allowed_signers"} {
		c := checkOf(t, r, name)
		if c.Status != NA || strings.Contains(c.Detail, "skipped") || !strings.Contains(c.Detail, "not used") {
			t.Errorf("%s = %+v, want n/a, not used, and not a skipped row", name, c)
		}
	}
}

// A signer list beside the approver keeps its rows: an SSH-signed plan still runs, and the
// list that approves it is still checked.
func TestAnApproverBesideSignersKeepsTheSSHRows(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.useApprover(pinnedApprover(helperApp(t)))
	r := g.run()
	if c := checkOf(t, r, "ssh-keygen"); c.Status != OK || !strings.Contains(c.Detail, fakeVersion) {
		t.Errorf("ssh-keygen = %+v, want the version row", c)
	}
	if c := checkOf(t, r, "allowed_signers"); c.Status != OK || !strings.Contains(c.Detail, "hardware-backed") {
		t.Errorf("allowed_signers = %+v, want the signer row", c)
	}
	// The write provider is still the write credential here: the helper is not named.
	if c := checkOf(t, r, "write credential"); c.Status != OK || !strings.Contains(c.Detail, "oidc provider") {
		t.Errorf("write credential = %+v, want the provider's row", c)
	}
}

// The write credential row agrees with the approver row (R2-3): where the approver cannot run,
// the helper holds no write credential for this process, so the row is n/a with the approver's
// own reason and is never OK. A shared dotfile configuration with gate.approver on Linux used to
// read "held by the Touch ID helper" there.
func TestDoctorWriteCredentialRowIsNAOffMac(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	calls := withTouchID(t, false, nil)
	g := newGateFixture(t)
	g.approverOnly(pinnedApprover(helperApp(t)))
	r := g.run()
	const reason = "the Touch ID approver works on macOS only"
	if c := checkOf(t, r, "write credential"); c.Status != NA || !strings.Contains(c.Detail, reason) || strings.Contains(c.Detail, "held by") {
		t.Errorf("write credential = %+v, want n/a with the approver row's reason and no claim that the helper holds it", c)
	}
	if c := checkOf(t, r, "approver"); c.Status != NA || !strings.Contains(c.Detail, reason) {
		t.Errorf("approver = %+v, want the reason the write credential row repeats", c)
	}
	if len(*calls) != 0 {
		t.Errorf("the bundle check ran off macOS: %+v", *calls)
	}
}

// The same row on a Mac where setup has not pinned the helper: n/a, naming setup, not OK.
func TestDoctorWriteCredentialRowIsNAForAnUnpinnedApprover(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	withTouchID(t, true, nil)
	g := newGateFixture(t)
	g.approverOnly(&config.Approver{Kind: config.KindTouchID, HelperPath: helperApp(t)})
	c := checkOf(t, g.run(), "write credential")
	if c.Status != NA || !strings.Contains(c.Detail, "setup has not pinned") || strings.Contains(c.Detail, "held by") {
		t.Errorf("write credential = %+v, want n/a saying setup has not pinned the helper", c)
	}
}
