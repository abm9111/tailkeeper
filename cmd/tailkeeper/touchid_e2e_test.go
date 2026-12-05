//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/doctor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/plantest"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// The made-up names of the Touch ID ceremony: a Team ID, the device the plan changes and the
// tags it sets. The fake API's device carries tag:old before the change.
const (
	e2eTeam   = "ABCDE12345"
	e2eDevice = "nAAAA11CNTRL"
	e2eTags   = "tag:new,tag:prod"
)

// e2ePolicy is a live policy that lets tag:tailkeeper own the three tags the setup chooses.
const e2ePolicy = `{
  "tagOwners": {
    "tag:tailkeeper": ["autogroup:admin"],
    "tag:new": ["tag:tailkeeper"],
    "tag:old": ["tag:tailkeeper"],
    "tag:prod": ["tag:tailkeeper"],
  },
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
}`

// e2eTiming bounds every wait of an approval, so a script that goes wrong fails in seconds.
var e2eTiming = approver.Timing{Hello: 5 * time.Second, ResultBound: 30 * time.Second, CancelWait: 5 * time.Second}

// stepClock is the clock of the App under test. A plan's ID hashes its second of creation, so
// two identical plans made in one second are one plan; a test that wants a second plan moves
// the clock.
type stepClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *stepClock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// bundleCall is one question the doctor put to the bundle check.
type bundleCall struct{ path, team string }

// touchIDRig is the owner's Mac without a Mac: a user configuration in a directory of its own,
// a fake API that serves a policy and a device, a folder that stands for the helper app, and
// the fake helper. It says that the helper can run here, and reads the Team ID and the bundle
// from stand-ins, for the length of the test.
type touchIDRig struct {
	t      *testing.T
	api    *apitest.Fake
	dirs   *config.Dirs
	fake   *helpertest.Fake
	clock  *stepClock
	helper string

	mu      sync.Mutex
	teams   []string
	bundles []bundleCall
}

// e2eBody is the owner's user configuration: a comment that setup must keep, the one context,
// the presence requirement for escalation plans, and the approver block with the helper in
// the folder the test made. A block with no pin is the state before setup.
func e2eBody(helper, hash string) string {
	block := `{"kind": "touchid", "helperPath": ` + strconv.Quote(helper)
	if hash != "" {
		block += `, "teamId": ` + strconv.Quote(e2eTeam) + `, "keySetHash": ` + strconv.Quote(hash)
	}
	block += `}`
	return `{
  // the owner's own note, which setup keeps when it writes the approver block
  "contexts": {"test": {"tailnetId": ` + strconv.Quote(apitest.Tailnet) + `, "credentials": {"read": {"provider": "env"}}}},
  "gate": {"minAssurance": {"escalation": "presence"}, "approver": ` + block + `},
}`
}

// newTouchIDRig makes the rig for a fake helper that runs the script b. A pinned rig starts
// with the block setup would have written; an unpinned one starts before setup.
func newTouchIDRig(t *testing.T, b helpertest.Behaviour, pinned bool) *touchIDRig {
	t.Helper()
	r := &touchIDRig{t: t, fake: helpertest.New(t, b), clock: &stepClock{now: time.Now()}}
	r.helper = filepath.Join(t.TempDir(), "tailkeeper Approver.app")
	if err := os.Mkdir(r.helper, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.SetTouchIDSupported(true))
	t.Cleanup(doctor.SetTouchIDSupported(true))
	t.Cleanup(app.SetTeamIDReader(func(_ context.Context, path string) (string, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.teams = append(r.teams, path)
		return e2eTeam, nil
	}))
	t.Cleanup(doctor.SetBundleCheck(func(_ context.Context, path, team string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.bundles = append(r.bundles, bundleCall{path, team})
		return nil
	}))
	r.api = apitest.New(t)
	r.api.Scope = "devices:core"
	r.api.SetDevice(e2eDevice, []string{"tag:old"})
	// A tagged device, so that adding a tag is an escalation and not the irreversible change
	// a user-owned device's would be.
	r.api.JSON("GET", "/api/v2/device/"+e2eDevice, 200, `{"id":"`+e2eDevice+`","user":"tagged-devices","tags":["tag:old"]}`)
	r.api.ServeDetails(apitest.DetailsOK(e2ePolicy, `"e1"`, nil, nil))
	root := t.TempDir()
	r.dirs = &config.Dirs{System: filepath.Join(root, "etc"), User: filepath.Join(root, "user"),
		State: filepath.Join(root, "state"), Logs: filepath.Join(root, "logs")}
	if err := os.MkdirAll(r.dirs.User, 0o700); err != nil {
		t.Fatal(err)
	}
	hash := ""
	if pinned {
		hash = r.fake.PinnedHash()
	}
	if err := os.WriteFile(r.configPath(), []byte(e2eBody(r.helper, hash)), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *touchIDRig) configPath() string { return filepath.Join(r.dirs.User, config.FileName) }

// build is app.Build over the rig, as many times as a test needs it: each App reads the
// configuration as it is on disk then. Its approval service runs the fake helper under the
// test's own timing and is closed when the test ends. Where the helper cannot run, Build
// makes no service, and the App has none.
func (r *touchIDRig) build() *app.App {
	r.t.Helper()
	env := map[string]string{creds.EnvClientID: apitest.ClientID, creds.EnvClientSecret: apitest.ClientSecret}
	a, err := app.Build(context.Background(), app.Options{
		Dirs: r.dirs, Stat: func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
		Getenv:      func(k string) string { return env[k] },
		Now:         r.clock.read,
		API:         api.Options{BaseURL: r.api.URL(), Sleep: func(context.Context, time.Duration) error { return nil }},
		NewLauncher: r.fake.Factory(),
	})
	if err != nil {
		r.t.Fatal(err)
	}
	if a.Approval != nil {
		a.Approval.Close()
		a.Approval = approval.New(approval.Options{NewLauncher: r.fake.Factory(), Timing: e2eTiming})
		r.t.Cleanup(a.Approval.Close)
	}
	return a
}

// writeThroughTheAPI is the write the real helper makes once the person has approved: one
// token request for devices:core and the plan's tags, and one tag write for the plan's device.
// It reports what the helper reports: the HTTP status and applied, or failed.
func (r *touchIDRig) writeThroughTheAPI(ctx context.Context, facts helpertest.PlanFacts) (int, string) {
	w, err := api.NewWriter(ctx, apitest.Tailnet,
		creds.Write{Kind: creds.KindOAuth, ClientID: apitest.ClientID, ClientSecret: creds.NewSecret(apitest.ClientSecret)},
		[]string{"devices:core"}, facts.Tags, []string{"POST " + api.Path("device/%s/tags", facts.Device)},
		api.Options{BaseURL: r.api.URL(), Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		r.t.Errorf("the fake helper's writer: %v", err)
		return 0, "failed"
	}
	status, err := w.SetDeviceTags(ctx, facts.Device, facts.Tags)
	if err != nil {
		r.t.Errorf("the fake helper's tag write: %v", err)
		return status, "failed"
	}
	return status, "applied"
}

// run runs one command line against a, the way the terminal does, and returns its exit status
// and what it printed on standard output and standard error.
func e2eRun(a *app.App, args ...string) (int, string, string) {
	r, out, errOut := ceremonyRunner(a)
	code := r.Run(context.Background(), args)
	return code, out.String(), errOut.String()
}

// e2eReceipt is the part of a plan receipt the tests read.
type e2eReceipt struct {
	PlanID        string   `json:"planId"`
	EffectiveTier string   `json:"effective_tier"`
	ApproveVia    []string `json:"approve_via"`
}

// e2ePlan makes a plan with devices set-tags and returns its receipt.
func e2ePlan(t *testing.T, a *app.App) e2eReceipt {
	t.Helper()
	code, out, errOut := e2eRun(a, "--json", "devices", "set-tags", e2eDevice, "--tags", e2eTags)
	if code != 0 {
		t.Fatalf("set-tags exit %d: %s", code, errOut)
	}
	var receipt e2eReceipt
	if err := json.Unmarshal([]byte(out), &receipt); err != nil || receipt.PlanID == "" {
		t.Fatalf("receipt %s: %v", out, err)
	}
	return receipt
}

// e2eStatus is the status `plan status` reports for a plan.
func e2eStatus(t *testing.T, a *app.App, id string) string {
	t.Helper()
	code, out, errOut := e2eRun(a, "--json", "plan", "status", id)
	if code != 0 {
		t.Fatalf("plan status exit %d: %s", code, errOut)
	}
	var got struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("plan status output %s: %v", out, err)
	}
	return got.Status
}

// e2eFailure is the error document a failed command prints with --json.
type e2eFailure struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Hint    string `json:"hint"`
	} `json:"error"`
}

// e2eFailureOf reads the error document of a failed --json command from what it printed.
func e2eFailureOf(t *testing.T, out, errOut string) e2eFailure {
	t.Helper()
	var f e2eFailure
	for _, text := range []string{out, errOut} {
		if json.Unmarshal([]byte(text), &f) == nil && f.Error.Code != "" {
			return f
		}
	}
	t.Fatalf("no error document in stdout %q or stderr %q", out, errOut)
	return f
}

// e2eAuditLines are the audit lines of one event for one plan, oldest first.
func e2eAuditLines(t *testing.T, a *app.App, event, planID string) []map[string]any {
	t.Helper()
	lines, err := audit.Tail(a.AuditPath, 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range lines {
		if l["event"] == event && l["plan"] == planID {
			out = append(out, l)
		}
	}
	return out
}

// The whole Touch ID ceremony in one process: setup through the command line writes the pin
// into the configuration, a new App reads it, a plan is made, the fake helper approves it
// (Mac password counted as presence) and writes through the fake API, and the status, the
// audit log and doctor all say what happened.
func TestTouchIDCeremonyAgainstTheFakes(t *testing.T) {
	rig := newTouchIDRig(t, helpertest.SetupKeys, false)
	rig.fake.Write = rig.writeThroughTheAPI

	// Setup: the policy lets tag:tailkeeper own the chosen tags, the helper answers with its
	// keys, and the user configuration gains the block that pins them.
	setupApp := rig.build()
	code, out, errOut := e2eRun(setupApp, "--json", "setup", "writes", "--tags", "tag:new,tag:old,tag:prod")
	if code != 0 {
		t.Fatalf("setup writes exit %d: %s", code, errOut)
	}
	var setup struct {
		Status          string `json:"status"`
		RestartRequired bool   `json:"restartRequired"`
	}
	if err := json.Unmarshal([]byte(out), &setup); err != nil || setup.Status != "configured" || !setup.RestartRequired {
		t.Fatalf("setup output %s: %v, want configured with a restart notice", out, err)
	}
	disk, err := os.ReadFile(rig.configPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(disk), "the owner's own note") {
		t.Errorf("setup dropped the owner's comment from the configuration:\n%s", disk)
	}
	loaded, err := config.Load(*rig.dirs, config.CheckOwnership)
	if err != nil {
		t.Fatalf("the configuration setup wrote does not load: %v", err)
	}
	block, ok := loaded.Config.Gate.TouchID()
	if !ok || block.TeamID != e2eTeam || block.KeySetHash != rig.fake.PinnedHash() || block.Path() != rig.helper {
		t.Fatalf("approver block = %+v, want the Team ID from the bundle, the fake's key-set hash and the owner's helper path", block)
	}
	rig.mu.Lock()
	if len(rig.teams) != 1 || rig.teams[0] != rig.helper {
		t.Errorf("the Team ID was read from %v, want once from the helper's folder", rig.teams)
	}
	rig.mu.Unlock()

	// A new App from the reloaded configuration, and a helper that now approves.
	rig.fake.Behaviour = helpertest.Approves
	rig.fake.PasswordAsPresence = true
	a := rig.build()
	receipt := e2ePlan(t, a)
	planID := receipt.PlanID
	if len(receipt.ApproveVia) == 0 || receipt.ApproveVia[0] != "plan_apply "+planID {
		t.Errorf("approve_via = %v, want plan_apply %s first", receipt.ApproveVia, planID)
	}
	if receipt.EffectiveTier != "escalation" {
		t.Errorf("effective_tier = %q, want escalation: the plan adds tags to a tagged device", receipt.EffectiveTier)
	}
	if got := e2eStatus(t, a, planID); got != "pending" {
		t.Errorf("plan status before the approval = %q, want pending", got)
	}

	code, out, errOut = e2eRun(a, "--json", "plan", "apply", planID)
	if code != 0 {
		t.Fatalf("plan apply exit %d: %s", code, errOut)
	}
	var applied struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &applied); err != nil || applied.Status != "applied" {
		t.Fatalf("plan apply output %s: %v, want applied", out, err)
	}
	writes := rig.api.Writes()
	if len(writes) != 1 {
		t.Fatalf("%d tag writes, want exactly 1", len(writes))
	}
	if got := strings.Join(writes[0].Tags, ","); got != e2eTags {
		t.Errorf("written tags = %q, want %q", got, e2eTags)
	}
	if got := rig.api.TokenForm().Get("scope"); got != "devices:core" {
		t.Errorf("token scope = %q, want devices:core", got)
	}
	if got := e2eStatus(t, a, planID); got != "applied" {
		t.Errorf("plan status after the approval = %q, want applied", got)
	}

	// The audit log: the intent is written before the helper and names no approval; the result
	// names the helper's approval, at presence because the password was counted.
	intents := e2eAuditLines(t, a, "write_intent", planID)
	if len(intents) != 1 {
		t.Fatalf("%d write_intent lines, want 1", len(intents))
	}
	if _, has := intents[0]["approver"]; has {
		t.Errorf("the write_intent line names an approver: %v", intents[0])
	}
	results := e2eAuditLines(t, a, "write_result", planID)
	if len(results) != 1 {
		t.Fatalf("%d write_result lines, want 1", len(results))
	}
	if r := results[0]; r["approver"] != "touchid" || r["assurance"] != "presence" || r["passwordAsPresence"] != true {
		t.Errorf("write_result = %v, want touchid at presence with passwordAsPresence", r)
	}

	// Doctor: the helper's bundle was checked against the pinned Team ID, and the opt-in row
	// says that the last approval counted the password.
	_, out, _ = e2eRun(a, "--json", "doctor")
	var report doctor.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("doctor output %s: %v", out, err)
	}
	rows := map[string]doctor.Check{}
	for _, c := range report.Checks {
		rows[c.Name] = c
	}
	if row := rows["approver"]; row.Status != doctor.OK {
		t.Errorf("doctor row approver = %+v, want ok", row)
	}
	if row := rows["approver opt-in"]; !strings.Contains(row.Detail, "password counts as presence") {
		t.Errorf("doctor row approver opt-in = %+v, want it to say the password counted", row)
	}
	rig.mu.Lock()
	defer rig.mu.Unlock()
	if len(rig.bundles) != 1 || rig.bundles[0] != (bundleCall{rig.helper, e2eTeam}) {
		t.Errorf("the bundle was checked as %v, want once against the helper's folder and the pinned Team ID", rig.bundles)
	}
}

// A person's deny is final: the plan reads denied, applying it again is refused without a
// second helper, and a new set-tags makes a new plan.
func TestTouchIDDeniedPlanStaysDeniedAndNeedsANewPlan(t *testing.T) {
	rig := newTouchIDRig(t, helpertest.Denies, true)
	a := rig.build()
	planID := e2ePlan(t, a).PlanID
	code, _, errOut := e2eRun(a, "plan", "apply", planID)
	if code != 3 || !strings.Contains(errOut, "approval_denied") {
		t.Fatalf("plan apply after a deny: exit %d, stderr %q, want exit 3 with approval_denied", code, errOut)
	}
	if got := e2eStatus(t, a, planID); got != "denied" {
		t.Errorf("plan status after a deny = %q, want denied", got)
	}
	code, _, errOut = e2eRun(a, "plan", "apply", planID)
	if code != 3 || !strings.Contains(errOut, "approval_denied") {
		t.Errorf("plan apply of the denied plan: exit %d, stderr %q, want exit 3 with approval_denied", code, errOut)
	}
	if got := rig.fake.Launches(); len(got) != 1 {
		t.Errorf("launches = %v, want the one helper of the first apply", got)
	}
	if got := len(rig.api.Writes()); got != 0 {
		t.Errorf("%d tag writes after a deny, want none", got)
	}
	rig.clock.advance(2 * time.Second)
	next := e2ePlan(t, a).PlanID
	if next == planID {
		t.Fatalf("a new set-tags answered the denied plan %s again", planID)
	}
	if got := e2eStatus(t, a, next); got != "pending" {
		t.Errorf("plan status of the new plan = %q, want pending", got)
	}
	if got := e2eStatus(t, a, planID); got != "denied" {
		t.Errorf("plan status of the old plan = %q, want it to stay denied", got)
	}
}

// A helper that is busy with another window refuses before the person sees anything: the plan
// is left as it was, and the same plan goes through once the helper is free.
func TestTouchIDBusyHelperLeavesThePlanPending(t *testing.T) {
	rig := newTouchIDRig(t, helpertest.Busy, true)
	a := rig.build()
	planID := e2ePlan(t, a).PlanID
	if code, _, _ := e2eRun(a, "plan", "apply", planID); code == 0 {
		t.Fatal("plan apply succeeded against a busy helper")
	}
	if got := e2eStatus(t, a, planID); got != "pending" {
		t.Fatalf("plan status after a busy helper = %q, want pending", got)
	}
	if got := len(rig.api.Writes()); got != 0 {
		t.Errorf("%d tag writes while the helper was busy, want none", got)
	}
	rig.fake.Behaviour = helpertest.Approves
	rig.fake.PasswordAsPresence = true
	rig.fake.Write = rig.writeThroughTheAPI
	if code, _, errOut := e2eRun(a, "plan", "apply", planID); code != 0 {
		t.Fatalf("plan apply once the helper was free: exit %d: %s", code, errOut)
	}
	if got := e2eStatus(t, a, planID); got != "applied" {
		t.Errorf("plan status after the second try = %q, want applied", got)
	}
	if got := len(rig.api.Writes()); got != 1 {
		t.Errorf("%d tag writes, want exactly 1", got)
	}
}

// A busy helper is an error a person can read: its own code, a message in plain words and one
// thing to do, and nothing of the connection that carried it.
func TestTouchIDBusyHelperIsAPlainErrorAtTheCommandLine(t *testing.T) {
	rig := newTouchIDRig(t, helpertest.Busy, true)
	a := rig.build()
	planID := e2ePlan(t, a).PlanID
	code, out, errOut := e2eRun(a, "--json", "plan", "apply", planID)
	if code == 0 {
		t.Fatal("plan apply succeeded against a busy helper")
	}
	got := e2eFailureOf(t, out, errOut)
	want := tkerr.From(approver.RefusalError(approver.ResultBody{Outcome: "refused", Refusal: "busy"}))
	if got.Error.Code != string(want.Code) || got.Error.Message != want.Message || got.Error.Hint != want.Hint {
		t.Errorf("error = %+v, want the busy refusal's own %s, message and hint", got.Error, want.Code)
	}
	for _, wire := range []string{"EOF", "broken pipe", "reset by peer", "frame", "closed the connection", "hello"} {
		if strings.Contains(got.Error.Message+got.Error.Hint, wire) {
			t.Errorf("the error mentions %q, which a person cannot act on: %+v", wire, got.Error)
		}
	}
}

// A setup the helper refuses says which refusal it was, in that refusal's own words, and
// changes nothing: the configuration is as it was.
func TestTouchIDSetupRefusalIsNamed(t *testing.T) {
	for _, name := range []string{"over_scoped", "token_failed", "already_configured"} {
		t.Run(name, func(t *testing.T) {
			rig := newTouchIDRig(t, helpertest.SetupRefuses, false)
			rig.fake.Refusal = name
			a := rig.build()
			before, err := os.ReadFile(rig.configPath())
			if err != nil {
				t.Fatal(err)
			}
			code, out, errOut := e2eRun(a, "--json", "setup", "writes", "--tags", "tag:new,tag:old,tag:prod")
			if code == 0 {
				t.Fatalf("setup succeeded although the helper refused with %s", name)
			}
			got := e2eFailureOf(t, out, errOut)
			want := tkerr.From(approver.RefusalError(approver.ResultBody{Outcome: "refused", Refusal: name}))
			if got.Error.Code != string(want.Code) || got.Error.Message != want.Message || got.Error.Hint != want.Hint {
				t.Errorf("error = %+v, want the %s refusal's own %s, message and hint", got.Error, name, want.Code)
			}
			notConfigured := tkerr.From(approver.RefusalError(approver.ResultBody{Outcome: "refused", Refusal: "not_configured"}))
			if got.Error.Message == notConfigured.Message {
				t.Errorf("the refusal %s travelled as not_configured: %+v", name, got.Error)
			}
			after, err := os.ReadFile(rig.configPath())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Error("the configuration changed although the setup was refused")
			}
		})
	}
}

// Where the helper cannot run, setup says so and starts nothing, the planner makes no plan
// (R3-03: the approver is no write route there), and an App that has no approval service
// refuses to apply a plan that needs one, such as a plan that was made where the helper runs
// and is read again from a copied state directory.
func TestTouchIDOffMacRefusesWithUnsupportedTarget(t *testing.T) {
	rig := newTouchIDRig(t, helpertest.Approves, true)
	planID := e2ePlan(t, rig.build()).PlanID
	t.Cleanup(app.SetTouchIDSupported(false))
	a := rig.build()
	if a.Approval != nil {
		t.Fatal("Build made an approval service although the helper cannot run here")
	}
	code, out, errOut := e2eRun(a, "--json", "setup", "writes", "--tags", "tag:new")
	if code == 0 {
		t.Fatal("setup succeeded where the helper cannot run")
	}
	if got := e2eFailureOf(t, out, errOut); got.Error.Code != "unsupported_target" || !strings.Contains(got.Error.Message, "macOS") {
		t.Errorf("setup error = %+v, want unsupported_target naming macOS", got.Error)
	}
	code, out, errOut = e2eRun(a, "--json", "devices", "set-tags", e2eDevice, "--tags", e2eTags)
	if code == 0 {
		t.Fatal("a plan was made where the Touch ID approver cannot run")
	}
	if got := e2eFailureOf(t, out, errOut); got.Error.Code != "credential_class_disabled" || !strings.Contains(got.Error.Message, "macOS") {
		t.Errorf("set-tags error = %+v, want credential_class_disabled naming macOS", got.Error)
	}
	code, out, errOut = e2eRun(a, "--json", "plan", "apply", planID)
	if code == 0 {
		t.Fatal("plan apply succeeded with no approval service")
	}
	if got := e2eFailureOf(t, out, errOut); got.Error.Code != "unsupported_target" {
		t.Errorf("plan apply error = %+v, want unsupported_target", got.Error)
	}
	if got := rig.fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want no helper where it cannot run", got)
	}
	if got := e2eStatus(t, a, planID); got != "pending" {
		t.Errorf("plan status = %q, want pending: nothing was claimed", got)
	}
}

// A plan stored before the tag cap, with a tag of 65 characters, loads for the SSH route and is
// refused for the helper's before any window opens: the person is not asked to approve a plan
// the helper cannot read, and the plan is not claimed.
func TestTouchIDOldPlanWithALongTagIsRefusedBeforeTheHelper(t *testing.T) {
	rig := newTouchIDRig(t, helpertest.Approves, true)
	a := rig.build()
	st, err := a.PlanStore()
	if err != nil {
		t.Fatal(err)
	}
	const oldPlanID = "0123456789ab"
	p := plantest.Plan(t, oldPlanID, e2eDevice, []string{"tag:" + strings.Repeat("a", 65)}, time.Now())
	p.Context, p.TailnetID = "test", apitest.Tailnet
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := e2eRun(a, "--json", "plan", "apply", oldPlanID)
	if code == 0 {
		t.Fatal("plan apply accepted a plan the helper cannot read")
	}
	if got := e2eFailureOf(t, out, errOut); got.Error.Code != "plan_invalid" || strings.Contains(got.Error.Message, strings.Repeat("a", 65)) {
		t.Errorf("error = %+v, want plan_invalid that does not repeat the tag", got.Error)
	}
	if got := rig.fake.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want no helper for a plan it cannot read", got)
	}
	if got := e2eStatus(t, a, oldPlanID); got != "pending" {
		t.Errorf("plan status = %q, want pending: the plan was not claimed", got)
	}
}

// The helper has written by the time Go checks its approval, so an approval Go cannot accept
// is never reported as applied: a Mac password without the opt-in is session assurance, the
// escalation tier asks for presence, and the plan ends outcome_unknown with the write on the
// tailnet and the audit log saying so.
func TestTouchIDWriteThatFailsVerificationIsOutcomeUnknown(t *testing.T) {
	rig := newTouchIDRig(t, helpertest.Approves, true)
	rig.fake.Write = rig.writeThroughTheAPI
	a := rig.build()
	planID := e2ePlan(t, a).PlanID
	code, out, errOut := e2eRun(a, "--json", "plan", "apply", planID)
	if code == 0 {
		t.Fatalf("plan apply reported success for an approval Go cannot accept: %s", out)
	}
	if got := e2eFailureOf(t, out, errOut); got.Error.Code != "outcome_unknown" {
		t.Errorf("error = %+v, want outcome_unknown", got.Error)
	}
	if got := e2eStatus(t, a, planID); got != "outcome_unknown" {
		t.Errorf("plan status = %q, want outcome_unknown", got)
	}
	if got := len(rig.api.Writes()); got != 1 {
		t.Errorf("%d tag writes, want the one the helper made", got)
	}
	results := e2eAuditLines(t, a, "write_result", planID)
	if len(results) != 1 || results[0]["status"] != "outcome_unknown" {
		t.Errorf("write_result lines = %v, want one outcome_unknown", results)
	}
}
