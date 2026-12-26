//go:build !windows

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tkerr"
	"github.com/abm9111/tailkeeper/internal/tools"
)

// setupConfig is the owner's user configuration: a comment that setup must keep when it
// writes the approver block, one context and no block yet.
const setupConfig = `{
  // the owner's own note, which setup keeps when it writes the approver block
  "contexts": {"test": {"tailnetId": "T1234CNTRL", "credentials": {"read": {"provider": "env"}}}},
}`

// The live policies the setup reads. policyReady lets tag:tailkeeper own tag:a and tag:b, and
// is owned by the admins; each of the others is wrong in one way.
const (
	policyReady = `{
  "tagOwners": {
    "tag:tailkeeper": ["autogroup:admin"],
    "tag:a": ["tag:tailkeeper"],
    "tag:b": ["group:eng", "tag:tailkeeper"],
  },
  "groups": {"group:eng": ["pat@example.com"]},
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
}`
	policyNoOwnerForTailkeeper = `{"tagOwners": {"tag:a": ["tag:tailkeeper"]}}`
	policyOwnsMoreThanChosen   = `{"tagOwners": {"tag:tailkeeper": ["autogroup:admin"], "tag:a": ["tag:tailkeeper"], "tag:z": ["tag:tailkeeper"]}}`
)

// setupClock is the After of an approval service for a setup test: it ends the wait of fire
// at once (an MCP caller's three seconds, say) and waits for real for every other. It records
// every duration it was asked for.
type setupClock struct {
	fire  time.Duration
	mu    sync.Mutex
	asked []time.Duration
}

func (c *setupClock) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.asked = append(c.asked, d)
	c.mu.Unlock()
	if c.fire > 0 && d == c.fire {
		fired := make(chan time.Time, 1)
		fired <- time.Now()
		return fired
	}
	return time.After(d)
}

// askedFor reports whether a wait of exactly d was started.
func (c *setupClock) askedFor(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.asked, d)
}

// launchSpy records the helper path and Team ID of every launch the service makes.
type launchSpy struct {
	mu    sync.Mutex
	calls [][2]string
}

func (s *launchSpy) factory(f *helpertest.Fake) approver.LauncherFactory {
	return func(path, team string) approver.Launcher {
		s.mu.Lock()
		s.calls = append(s.calls, [2]string{path, team})
		s.mu.Unlock()
		return f.Factory()(path, team)
	}
}

// setupRig is a configuration directory with the owner's user configuration and a fake API
// that serves one live policy. build makes an App over them, as many times as a test needs.
type setupRig struct {
	t    *testing.T
	api  *apitest.Fake
	dirs *config.Dirs
}

// newSetupRig says the helper can run here, for the length of the test.
func newSetupRig(t *testing.T, policy, body string) *setupRig {
	t.Helper()
	was := touchIDSupported
	touchIDSupported = true
	t.Cleanup(func() { touchIDSupported = was })
	f := apitest.New(t)
	f.ServeDetails(apitest.DetailsOK(policy, `"e1"`, nil, nil))
	return &setupRig{t: t, api: f, dirs: dirs(t, body)}
}

// build is Build over the rig, with the approval service over the factory and the clock's
// waits. The service is closed when the test ends.
func (r *setupRig) build(factory approver.LauncherFactory, clock *setupClock) *App {
	r.t.Helper()
	env := map[string]string{creds.EnvClientID: apitest.ClientID, creds.EnvClientSecret: apitest.ClientSecret}
	a, err := Build(context.Background(), Options{
		Dirs: r.dirs, Stat: noCLI, Getenv: func(k string) string { return env[k] },
		API:         api.Options{BaseURL: r.api.URL(), Sleep: func(context.Context, time.Duration) error { return nil }},
		NewLauncher: factory,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	if a.Env.APIErr != nil {
		r.t.Fatalf("the read API is not available: %v", a.Env.APIErr)
	}
	a.Approval.Close()
	o := approval.Options{NewLauncher: factory, Timing: approvalTiming}
	if clock != nil {
		o.After = clock.after
	}
	a.Approval = approval.New(o)
	r.t.Cleanup(a.Approval.Close)
	return a
}

// configBytes is the user configuration as it is on disk now.
func (r *setupRig) configBytes() []byte {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dirs.User, config.FileName))
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

// bundleTeam makes teamIDOf answer team, and returns the paths it was asked about.
func bundleTeam(t *testing.T, team string) *[]string {
	t.Helper()
	var asked []string
	was := teamIDOf
	teamIDOf = func(_ context.Context, path string) (string, error) {
		asked = append(asked, path)
		return team, nil
	}
	t.Cleanup(func() { teamIDOf = was })
	return &asked
}

// asMCP is ctx as the MCP server gives it to a tool: the caller is an MCP client.
func asMCP(ctx context.Context) context.Context {
	return registry.WithCaller(ctx, registry.Caller{Kind: "mcp", Client: "test-client"})
}

// runSetup calls the setup_writes tool the way a surface does, tag rules included, and
// returns its answer.
func runSetup(ctx context.Context, t *testing.T, a *App, args string) (tools.SetupWritesOutput, error) {
	t.Helper()
	tool, ok := a.Registry.Get("setup_writes")
	if !ok {
		t.Fatal("setup_writes is not registered")
	}
	out, err := tool.Call(ctx, a.Env, json.RawMessage(args))
	if err != nil {
		return tools.SetupWritesOutput{}, err
	}
	got, ok := out.(tools.SetupWritesOutput)
	if !ok {
		t.Fatalf("setup_writes returned a %T", out)
	}
	return got, nil
}

// refusal fails the test when err is nil and returns it as a tailkeeper error otherwise.
func refusal(t *testing.T, err error) *tkerr.Error {
	t.Helper()
	if err == nil {
		t.Fatal("the call succeeded, want a refusal")
	}
	return tkerr.From(err)
}

// hasMember reports whether the configuration text holds the string member name with value,
// however the formatter aligned it.
func hasMember(disk, name, value string) bool {
	return regexp.MustCompile(`"` + regexp.QuoteMeta(name) + `":\s+"` + regexp.QuoteMeta(value) + `"`).MatchString(disk)
}

// waitFor polls until cond holds, for at most ten seconds: the fake helper runs on goroutines
// of its own.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// received reports whether the fake helper has read a frame of the kind.
func received(f *helpertest.Fake, kind approver.Kind) bool {
	for _, frame := range f.Received() {
		if frame.Kind == kind {
			return true
		}
	}
	return false
}

// A chosen tag the policy does not let tag:tailkeeper own is refused before the helper is
// asked, and the error gives the line that would put it right: the tag with its own owners
// and tag:tailkeeper.
func TestSetupWritesRefusesATagWithoutAnOwnerEntry(t *testing.T) {
	for name, c := range map[string]struct{ policy, line string }{
		"no entry": {
			`{"tagOwners": {"tag:tailkeeper": ["autogroup:admin"]}}`,
			`"tag:a": ["tag:tailkeeper"],`,
		},
		"an entry that leaves tag:tailkeeper out": {
			`{"tagOwners": {"tag:tailkeeper": ["autogroup:admin"], "tag:a": ["group:eng"]}}`,
			`"tag:a": ["group:eng", "tag:tailkeeper"],`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newSetupRig(t, c.policy, setupConfig)
			f := helpertest.New(t, helpertest.SetupKeys)
			a := rig.build(f.Factory(), nil)
			before := rig.configBytes()
			_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a"]}`)
			e := refusal(t, err)
			if e.Code != tkerr.ValidationFailed || !strings.Contains(e.Message, "tag:a") || !strings.Contains(e.Hint, c.line) {
				t.Errorf("error = %s %q, hint %q, want validation_failed naming tag:a and giving %s", e.Code, e.Message, e.Hint, c.line)
			}
			if got := f.Launches(); len(got) != 0 {
				t.Errorf("launches = %v, want no helper for a policy that is refused", got)
			}
			if !bytes.Equal(rig.configBytes(), before) {
				t.Error("the configuration changed although the setup was refused")
			}
		})
	}
}

// tag:tailkeeper must have an entry of its own: without one nobody owns the write client's
// tag, and the console will not let the owner give the client it.
func TestSetupWritesRefusesWhenTailkeeperHasNoOwnerEntryItself(t *testing.T) {
	rig := newSetupRig(t, policyNoOwnerForTailkeeper, setupConfig)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a"]}`)
	e := refusal(t, err)
	if e.Code != tkerr.ValidationFailed || !strings.Contains(e.Message, "tag:tailkeeper has no tagOwners entry of its own") ||
		!strings.Contains(e.Hint, `"tag:tailkeeper": ["autogroup:admin"],`) {
		t.Errorf("error = %s %q, hint %q, want the missing entry named and a line for it", e.Code, e.Message, e.Hint)
	}
	if got := f.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none", got)
	}
}

// A policy that lets tag:tailkeeper own a tag the owner did not choose gives the write client
// more than the setup was asked for (decision D7): refused, naming the tag.
func TestSetupWritesRefusesWhenTailkeeperOwnsMoreThanChosen(t *testing.T) {
	rig := newSetupRig(t, policyOwnsMoreThanChosen, setupConfig)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a"]}`)
	e := refusal(t, err)
	if e.Code != tkerr.ValidationFailed || !strings.Contains(e.Message, "tag:tailkeeper also owns tag:z, which were not chosen") ||
		!strings.Contains(e.Hint, "remove tag:tailkeeper from the owners of tag:z") {
		t.Errorf("error = %s %q, hint %q, want tag:z named as owned and not chosen", e.Code, e.Message, e.Hint)
	}
	if got := f.Launches(); len(got) != 0 {
		t.Errorf("launches = %v, want none", got)
	}
}

// The policy check names every problem at once, gives the entries that fix them, keeps the
// policy's own names escaped, and counts the tags past five. A policy that is right is nil.
func TestCheckSetupPolicyNamesEachProblemAndTheLinesToAdd(t *testing.T) {
	if err := checkSetupPolicy(map[string][]string{
		"tag:tailkeeper": {"autogroup:admin"}, "tag:a": {"tag:tailkeeper"}, "tag:b": {"tag:tailkeeper", "group:eng"},
	}, []string{"tag:a", "tag:b"}); err != nil {
		t.Fatalf("a policy that gives tag:tailkeeper exactly the chosen tags: %v", err)
	}
	owners := map[string][]string{
		"tag:a":        {"group:eng"},
		"tag:x\u202ey": {"tag:tailkeeper"},
	}
	for _, name := range []string{"tag:o1", "tag:o2", "tag:o3", "tag:o4", "tag:o5", "tag:o6", "tag:o7"} {
		owners[name] = []string{"tag:tailkeeper"}
	}
	err := checkSetupPolicy(owners, []string{"tag:a", "tag:b"})
	e := refusal(t, err)
	for _, want := range []string{
		"the policy does not let tag:tailkeeper own tag:a",
		"the policy does not let tag:tailkeeper own tag:b",
		"tag:tailkeeper has no tagOwners entry of its own",
		"tag:tailkeeper also owns tag:o1, tag:o2, tag:o3, tag:o4, tag:o5 and 3 more, which were not chosen",
	} {
		if !strings.Contains(e.Message, want) {
			t.Errorf("message %q lacks %q", e.Message, want)
		}
	}
	for _, want := range []string{
		`"tag:a": ["group:eng", "tag:tailkeeper"],`,
		`"tag:b": ["tag:tailkeeper"],`,
		`"tag:tailkeeper": ["autogroup:admin"],`,
		"remove tag:tailkeeper from the owners of tag:o1",
		"a group that lists tag:tailkeeper can change later",
	} {
		if !strings.Contains(e.Hint, want) {
			t.Errorf("hint %q lacks %q", e.Hint, want)
		}
	}
	// The bidi character in the one name the five shown do not reach, and in the full list,
	// never comes out raw.
	hostile := checkSetupPolicy(map[string][]string{"tag:x\u202ey": {"tag:tailkeeper"}, "tag:tailkeeper": {"autogroup:admin"}}, []string{"tag:a"})
	if m := refusal(t, hostile).Message; strings.ContainsRune(m, '\u202e') || !strings.Contains(m, `tag:x\u{202E}y`) {
		t.Errorf("message %q shows a policy name unescaped", m)
	}
}

// The setup frame carries the tags as the tool sorted them and the selected context's tailnet
// ID, and the only request to the API is the policy read the tool declares.
func TestSetupWritesSendsTheSetupFrameWithTheSelectedTailnet(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	out, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:b","tag:a"]}`)
	if err != nil {
		t.Fatalf("setup_writes: %v", err)
	}
	if out.Status != "configured" {
		t.Fatalf("status = %q, want configured", out.Status)
	}
	var body approver.SetupBody
	for _, frame := range f.Received() {
		if frame.Kind == approver.KindSetup {
			var err error
			if body, err = approver.DecodeSetup(frame); err != nil {
				t.Fatalf("the setup frame cannot be read: %v", err)
			}
		}
	}
	if !slices.Equal(body.Tags, []string{"tag:a", "tag:b"}) || body.TailnetID != apitest.Tailnet || body.Epoch != approver.SecurityEpoch {
		t.Errorf("setup body = %+v, want tags tag:a and tag:b, tailnet %s, epoch %d", body, apitest.Tailnet, approver.SecurityEpoch)
	}
	reqs := rig.api.Requests()
	if len(reqs) != 1 || reqs[0].Method != "GET" || reqs[0].Path != "/api/v2/tailnet/"+apitest.Tailnet+"/acl" {
		t.Errorf("API requests = %+v, want the one policy read", reqs)
	}
}

// After the helper's keys arrive the user configuration holds the block: the Team ID from the
// bundle and the hash of the keys, no helper path (the default), and the owner's comment is
// still there. The next load reads it as pinned.
func TestSetupWritesPinsTheKeysAndTheTeamID(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	out, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a","tag:b"]}`)
	if err != nil {
		t.Fatalf("setup_writes: %v", err)
	}
	if out.Status != "configured" || !out.RestartRequired || !slices.Equal(out.Tags, []string{"tag:a", "tag:b"}) ||
		out.Message != "Setup finished. Restart the MCP server so the write tools appear." {
		t.Errorf("output = %+v, want configured with the restart notice and the tags", out)
	}
	disk := string(rig.configBytes())
	for _, want := range []string{"the owner's own note", `"approver"`} {
		if !strings.Contains(disk, want) {
			t.Errorf("the configuration lacks %s:\n%s", want, disk)
		}
	}
	for name, value := range map[string]string{"kind": "touchid", "teamId": approvalTeam, "keySetHash": f.PinnedHash()} {
		if !hasMember(disk, name, value) {
			t.Errorf("the configuration has no %s of %s:\n%s", name, value, disk)
		}
	}
	if strings.Contains(disk, "helperPath") {
		t.Errorf("the configuration names a helper path although it is the default:\n%s", disk)
	}
	loaded, err := config.Load(*rig.dirs, config.CheckOwnership)
	if err != nil {
		t.Fatal(err)
	}
	block, ok := loaded.Config.Gate.TouchID()
	if !ok || !block.Pinned() || block.TeamID != approvalTeam || block.KeySetHash != f.PinnedHash() {
		t.Errorf("reloaded block = %+v, %v, want the pinned team and keys", block, ok)
	}
	// The running process keeps the view it loaded (decision D8): the new block is for the next.
	if _, ok := a.Loaded.Config.Gate.TouchID(); ok {
		t.Error("the running App's configuration changed under it")
	}
}

// A helper path the owner set is kept, and a block with no pin is not a reason to ask for the
// Team ID of a different bundle: the bundle is the one at that path.
func TestSetupWritesKeepsACustomHelperPath(t *testing.T) {
	const custom = "/Applications/Stand-in Approver.app"
	body := strings.Replace(setupConfig, `"contexts"`, `"gate": {"approver": {"kind": "touchid", "helperPath": "`+custom+`"}}, "contexts"`, 1)
	rig := newSetupRig(t, policyReady, body)
	asked := bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupKeys)
	spy := &launchSpy{}
	a := rig.build(spy.factory(f), nil)
	if _, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a","tag:b"]}`); err != nil {
		t.Fatalf("setup_writes: %v", err)
	}
	if !slices.Equal(*asked, []string{custom}) || len(spy.calls) != 1 || spy.calls[0] != [2]string{custom, approvalTeam} {
		t.Errorf("bundle asked about %v, launches %v, want the custom path both times", *asked, spy.calls)
	}
	if disk := string(rig.configBytes()); !hasMember(disk, "helperPath", custom) || !hasMember(disk, "teamId", approvalTeam) {
		t.Errorf("the configuration lost the custom path or gained no pin:\n%s", disk)
	}
}

// The Team ID is read from the bundle once, at the first setup (decision D2). A process that
// loads the pinned block uses the pin: the bundle is not asked again, and the launcher gets
// the pinned Team ID.
func TestSetupWritesTeamIDComesFromTheBundleOnce(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	asked := bundleTeam(t, approvalTeam)
	spy := &launchSpy{}
	first := helpertest.New(t, helpertest.SetupKeys)
	if _, err := runSetup(asMCP(context.Background()), t, rig.build(spy.factory(first), nil), `{"tags":["tag:a","tag:b"]}`); err != nil {
		t.Fatalf("first setup: %v", err)
	}
	second := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(spy.factory(second), nil)
	if block, _ := a.Loaded.Config.Gate.TouchID(); block.TeamID != approvalTeam {
		t.Fatalf("the second process loaded the block %+v, want the pinned team", block)
	}
	if _, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a","tag:b"]}`); err != nil {
		t.Fatalf("second setup: %v", err)
	}
	if !slices.Equal(*asked, []string{config.DefaultHelperPath}) {
		t.Errorf("the bundle was asked about %v, want the default path once", *asked)
	}
	want := [2]string{config.DefaultHelperPath, approvalTeam}
	if len(spy.calls) != 2 || spy.calls[0] != want || spy.calls[1] != want {
		t.Errorf("launches = %v, want both with the default path and the pinned team", spy.calls)
	}
}

// Each of the fourteen setup refusals reaches the caller under its own name and its own
// message, as the helper named it.
func TestSetupWritesNamesEachRefusal(t *testing.T) {
	names := []string{"bad_paste", "not_authenticated", "over_scoped", "scope_missing", "wrong_scope", "token_failed", "store_failed",
		"keys_failed", "test_denied", "proof_failed", "already_configured", "in_progress", "cancelled", "undo_incomplete"}
	seen := map[string]string{}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			rig := newSetupRig(t, policyReady, setupConfig)
			bundleTeam(t, approvalTeam)
			f := helpertest.New(t, helpertest.SetupRefuses)
			f.Refusal = name
			a := rig.build(f.Factory(), nil)
			before := rig.configBytes()
			_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a","tag:b"]}`)
			e := refusal(t, err)
			want := tkerr.From(approver.RefusalError(approver.ResultBody{Outcome: "refused", Refusal: name}))
			if e.Code != want.Code || e.Message != want.Message {
				t.Errorf("error = %s %q, want %s %q", e.Code, e.Message, want.Code, want.Message)
			}
			if other, dup := seen[e.Message]; dup {
				t.Errorf("%s has the message of %s: %q", name, other, e.Message)
			}
			seen[e.Message] = name
			if !bytes.Equal(rig.configBytes(), before) {
				t.Error("the configuration changed although the helper refused")
			}
		})
	}
	if len(seen) != len(names) {
		t.Errorf("%d distinct messages for %d refusals", len(seen), len(names))
	}
}

// An MCP caller waits approval.SetupPending and is told setup_pending while the window is
// open; the same call again joins it, and check says the same. Closing the window by hand
// ends it, and check then reports how it ended.
func TestSetupWritesPendingThenCheck(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupHolds)
	f.Refusal = "cancelled"
	spy := &launchSpy{}
	clock := &setupClock{fire: approval.SetupPending}
	a := rig.build(spy.factory(f), clock)
	ctx := asMCP(context.Background())
	first, err := runSetup(ctx, t, a, `{"tags":["tag:a","tag:b"]}`)
	if err != nil || first.Status != "setup_pending" || !slices.Equal(first.Tags, []string{"tag:a", "tag:b"}) || !strings.Contains(first.Message, "check") {
		t.Fatalf("first call = %+v, %v, want setup_pending with the tags and the way to check", first, err)
	}
	if !clock.askedFor(approval.SetupPending) {
		t.Error("the MCP call did not wait approval.SetupPending")
	}
	again, err := runSetup(ctx, t, a, `{"tags":["tag:a","tag:b"]}`)
	if err != nil || again.Status != "setup_pending" {
		t.Errorf("the same call again = %+v, %v, want it to join the open window", again, err)
	}
	checked, err := runSetup(ctx, t, a, `{"check":true}`)
	if err != nil || checked.Status != "setup_pending" || !slices.Equal(checked.Tags, []string{"tag:a", "tag:b"}) {
		t.Errorf("check = %+v, %v, want setup_pending with the tags", checked, err)
	}
	waitFor(t, "the helper to read the setup body", func() bool { return received(f, approver.KindSetup) })
	if len(spy.calls) != 1 {
		t.Errorf("launches = %v, want one helper for three calls", spy.calls)
	}
	live, ok := a.Approval.LookupSetup(apitest.Tailnet)
	if !ok {
		t.Fatal("the service does not know the setup it started")
	}
	live.Cancel()
	<-live.Done()
	_, err = runSetup(ctx, t, a, `{"check":true}`)
	if e := refusal(t, err); e.Code != tkerr.ApprovalDenied || !strings.Contains(e.Message, "cancelled") {
		t.Errorf("check after the cancel = %s %q, want approval_denied naming the cancel", e.Code, e.Message)
	}
}

// A call for other tags while a setup is open is a conflict: one window at a time, and it is
// for the tags it was opened with.
func TestSetupWritesWithOtherTagsWhileRunningIsAConflict(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupHolds)
	a := rig.build(f.Factory(), &setupClock{fire: approval.SetupPending})
	ctx := asMCP(context.Background())
	if out, err := runSetup(ctx, t, a, `{"tags":["tag:a","tag:b"]}`); err != nil || out.Status != "setup_pending" {
		t.Fatalf("first call = %+v, %v, want setup_pending", out, err)
	}
	_, err := runSetup(ctx, t, a, `{"tags":["tag:a"]}`)
	if e := refusal(t, err); e.Code != tkerr.Conflict {
		t.Errorf("error = %s %q, want conflict", e.Code, e.Message)
	}
	if got := f.Launches(); len(got) > 1 {
		t.Errorf("launches = %v, want at most the one helper", got)
	}
}

// A check with no setup behind it says so, and starts nothing.
func TestSetupWritesCheckWithNothingRunning(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	_, err := runSetup(asMCP(context.Background()), t, a, `{"check":true}`)
	if e := refusal(t, err); e.Code != tkerr.ValidationFailed || e.Message != "no setup is running" {
		t.Errorf("error = %s %q, want validation_failed, no setup is running", e.Code, e.Message)
	}
	if got := f.Launches(); len(got) != 0 || len(rig.api.Requests()) != 0 {
		t.Errorf("launches %v and requests %v, want a check to start nothing", got, rig.api.Requests())
	}
}

// A finished setup is remembered: a check after it says configured again, with the tags and
// the restart notice, rather than that no setup is running.
func TestSetupWritesCheckAfterSuccessSaysConfiguredAgain(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	ctx := asMCP(context.Background())
	if _, err := runSetup(ctx, t, a, `{"tags":["tag:a","tag:b"]}`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		out, err := runSetup(ctx, t, a, `{"check":true}`)
		if err != nil || out.Status != "configured" || !out.RestartRequired || !slices.Equal(out.Tags, []string{"tag:a", "tag:b"}) {
			t.Errorf("check %d = %+v, %v, want configured with the restart notice", i+1, out, err)
		}
	}
}

// The pin is written to the user configuration. The system configuration is the
// administrator's: setup refuses before it reads the policy or opens a window.
func TestSetupWritesRefusesASystemConfiguration(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	a.Loaded.Source = config.SourceSystem
	_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a","tag:b"]}`)
	if e := refusal(t, err); e.Code != tkerr.ConfigUnsafe {
		t.Errorf("error = %s %q, want config_unsafe", e.Code, e.Message)
	}
	if got := f.Launches(); len(got) != 0 || len(rig.api.Requests()) != 0 {
		t.Errorf("launches %v and requests %v, want neither", got, rig.api.Requests())
	}
}

// Off a Mac the helper cannot run: the setup is refused before anything is read or started.
func TestSetupWritesRefusesOffMac(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	touchIDSupported = false
	_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a"]}`)
	if e := refusal(t, err); e.Code != tkerr.UnsupportedTarget || !strings.Contains(e.Message, "macOS") {
		t.Errorf("error = %s %q, want unsupported_target naming macOS", e.Code, e.Message)
	}
	if got := f.Launches(); len(got) != 0 || len(rig.api.Requests()) != 0 {
		t.Errorf("launches %v and requests %v, want neither", got, rig.api.Requests())
	}
}

// A process that has no approval service, a call that names no tags, and a process that has no
// configuration to write to are each told which.
func TestSetupWritesNeedsAServiceAndAConfiguration(t *testing.T) {
	was := touchIDSupported
	touchIDSupported = true
	t.Cleanup(func() { touchIDSupported = was })
	if _, err := (&App{}).SetupWrites(context.Background(), registry.SetupWritesRequest{Tags: []string{"tag:a"}}); code(err) != tkerr.UnsupportedTarget {
		t.Errorf("no service: err = %v, want unsupported_target", err)
	}
	svc := approval.New(approval.Options{})
	t.Cleanup(svc.Close)
	if _, err := (&App{Approval: svc}).SetupWrites(context.Background(), registry.SetupWritesRequest{}); code(err) != tkerr.ValidationFailed {
		t.Errorf("no tags: err = %v, want validation_failed", err)
	}
	if _, err := (&App{Approval: svc}).SetupWrites(context.Background(), registry.SetupWritesRequest{Tags: []string{"tag:a"}}); code(err) != tkerr.ConfigMissing {
		t.Errorf("no configuration: err = %v, want config_missing", err)
	}
}

// A refusal leaves the configuration as it was: the bytes on disk are the owner's.
func TestSetupWritesLeavesTheConfigurationWhenTheHelperRefuses(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupRefuses)
	f.Refusal = "over_scoped"
	a := rig.build(f.Factory(), nil)
	before := rig.configBytes()
	_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a","tag:b"]}`)
	want := tkerr.From(approver.RefusalError(approver.ResultBody{Outcome: "refused", Refusal: "over_scoped"}))
	if e := refusal(t, err); e.Code != want.Code || e.Message != want.Message {
		t.Errorf("error = %s %q, want the helper's refusal %s %q", e.Code, e.Message, want.Code, want.Message)
	}
	if !bytes.Equal(rig.configBytes(), before) {
		t.Errorf("the configuration changed after a refusal:\n%s", rig.configBytes())
	}
}

// The helper is set up, and the configuration cannot be written (here: the file is gone). The
// error carries the exact block to add by hand, with the Team ID and the keys' hash.
func TestSetupWritesConfigWriteFailureShowsTheBlock(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	if err := os.Remove(filepath.Join(rig.dirs.User, config.FileName)); err != nil {
		t.Fatal(err)
	}
	_, err := runSetup(asMCP(context.Background()), t, a, `{"tags":["tag:a","tag:b"]}`)
	e := refusal(t, err)
	block, jsonErr := json.Marshal(config.Approver{Kind: config.KindTouchID, TeamID: approvalTeam, KeySetHash: f.PinnedHash()})
	if jsonErr != nil {
		t.Fatal(jsonErr)
	}
	if !strings.Contains(e.Message, "the helper is set up, but tailkeeper could not write its pin") || !strings.Contains(e.Message, `"approver": `+string(block)) {
		t.Errorf("message = %q, want the helper set up and the block to add by hand", e.Message)
	}
	if !strings.Contains(e.Hint, "restart the MCP server") {
		t.Errorf("hint = %q, want the restart", e.Hint)
	}
}

// A caller that is not an MCP client (the command line) waits for the end of the setup: it is
// not told pending after three seconds, though the clock would say so at once. It ends when
// the window is closed.
func TestSetupWritesBlocksForTheCommandLine(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupHolds)
	f.Refusal = "cancelled"
	clock := &setupClock{fire: approval.SetupPending}
	a := rig.build(f.Factory(), clock)
	type answer struct {
		out tools.SetupWritesOutput
		err error
	}
	done := make(chan answer, 1)
	go func() {
		out, err := runSetup(context.Background(), t, a, `{"tags":["tag:a","tag:b"]}`)
		done <- answer{out, err}
	}()
	waitFor(t, "the helper to read the setup body", func() bool { return received(f, approver.KindSetup) })
	select {
	case got := <-done:
		t.Fatalf("the command line was answered while the window was open: %+v, %v", got.out, got.err)
	case <-time.After(200 * time.Millisecond):
	}
	live, ok := a.Approval.LookupSetup(apitest.Tailnet)
	if !ok {
		t.Fatal("the service does not know the setup it started")
	}
	live.Cancel()
	got := <-done
	if e := refusal(t, got.err); e.Code != tkerr.ApprovalDenied {
		t.Errorf("error = %s %q, want approval_denied once the window was closed", e.Code, e.Message)
	}
	if clock.askedFor(approval.SetupPending) {
		t.Error("the command line waited approval.SetupPending")
	}
}

// An MCP call whose context ends while the window is open cancels it: the helper receives the
// cancel, the call ends approval_denied, and nothing is written.
func TestSetupWritesCancelOverMCPSendsCancel(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupHolds)
	f.Refusal = "cancelled"
	a := rig.build(f.Factory(), nil)
	before := rig.configBytes()
	ctx, cancel := context.WithCancel(asMCP(context.Background()))
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		_, err := runSetup(ctx, t, a, `{"tags":["tag:a","tag:b"]}`)
		done <- err
	}()
	waitFor(t, "the helper to read the setup body", func() bool { return received(f, approver.KindSetup) })
	cancel()
	if e := refusal(t, <-done); e.Code != tkerr.ApprovalDenied {
		t.Errorf("error = %s %q, want approval_denied", e.Code, e.Message)
	}
	if !received(f, approver.KindCancel) {
		t.Error("the helper never received a cancel")
	}
	if !bytes.Equal(rig.configBytes(), before) {
		t.Error("the configuration changed although the setup was cancelled")
	}
}

// Every end of a setup that is not the helper's keys has its own error; keys are no error.
func TestSetupFailureMapsEachEndOfASetup(t *testing.T) {
	keys := []approver.PinnedKey{{Class: approver.Passcode, X963: bytes.Repeat([]byte{4}, 65)}}
	refused := func(name string) approver.ResultBody { return approver.ResultBody{Outcome: "refused", Refusal: name} }
	for _, c := range []struct {
		name   string
		rep    approver.SetupReport
		runErr error
		want   tkerr.Code
	}{
		{"keys", approver.SetupReport{Keys: keys}, nil, ""},
		{"cancelled before the body was sent", approver.SetupReport{}, approver.ErrCancelled, tkerr.ApprovalDenied},
		{"a run error", approver.SetupReport{}, tkerr.New(tkerr.UpstreamUnavailable, "the helper could not start", ""), tkerr.UpstreamUnavailable},
		{"the helper's bound", approver.SetupReport{TimedOut: true}, nil, tkerr.ApprovalTimeout},
		{"a cancel Go sent and the helper answered", approver.SetupReport{HasResult: true, CancelSent: true, Result: refused("cancelled")}, nil, tkerr.ApprovalDenied},
		{"the window closed by the person", approver.SetupReport{HasResult: true, Result: refused("cancelled")}, nil, tkerr.ApprovalDenied},
		{"a refusal", approver.SetupReport{HasResult: true, Result: refused("over_scoped")}, nil, tkerr.From(approver.RefusalError(refused("over_scoped"))).Code},
		{"a result that is not a refusal", approver.SetupReport{HasResult: true, Result: approver.ResultBody{Outcome: "applied"}}, nil, tkerr.Internal},
		{"nothing at all", approver.SetupReport{}, nil, tkerr.Internal},
	} {
		err := setupFailure(c.rep, c.runErr)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: err = %v, want nil", c.name, err)
		case c.want != "" && (err == nil || tkerr.From(err).Code != c.want):
			t.Errorf("%s: err = %v, want %s", c.name, err, c.want)
		}
	}
	// A plain cancelled refusal is the person's own, which the helper names itself.
	own := tkerr.From(setupFailure(approver.SetupReport{HasResult: true, Result: refused("cancelled")}, nil))
	if want := tkerr.From(approver.RefusalError(refused("cancelled"))); own.Message != want.Message {
		t.Errorf("a cancel the person made reads %q, want the helper's own %q", own.Message, want.Message)
	}
	if err := setupFailure(approver.SetupReport{}, errors.New("plain")); err == nil {
		t.Error("an error that is not a tailkeeper error was dropped")
	}
}

// Build wires the surface's setup: the registry tool reaches App.SetupWrites through Env.
func TestBuildWiresSetupWrites(t *testing.T) {
	a, err := Build(context.Background(), Options{Dirs: dirs(t, ""), Stat: noCLI})
	if err != nil {
		t.Fatal(err)
	}
	if a.Approval != nil {
		t.Cleanup(a.Approval.Close)
	}
	if a.Env.SetupWrites == nil {
		t.Fatal("Build did not wire Env.SetupWrites")
	}
}
