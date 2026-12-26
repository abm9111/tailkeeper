//go:build darwin

package mcpserver

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// setupPolicy is a live policy that lets tag:tailkeeper own tag:a and tag:b and nothing else.
const setupPolicy = `{
  "tagOwners": {
    "tag:tailkeeper": ["autogroup:admin"],
    "tag:a": ["tag:tailkeeper"],
    "tag:b": ["tag:tailkeeper"],
  },
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
}`

// setupWait is the After of an approval service whose MCP setup wait ends at once, so a test
// sees what a call that waited approval.SetupPending sees, without waiting. It records every
// duration it was asked for; every other wait is real.
type setupWait struct {
	mu    sync.Mutex
	asked []time.Duration
}

func (c *setupWait) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.asked = append(c.asked, d)
	c.mu.Unlock()
	if d == approval.SetupPending {
		fired := make(chan time.Time, 1)
		fired <- time.Now()
		return fired
	}
	return time.After(d)
}

func (c *setupWait) askedFor(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.asked, d)
}

// setupApp is the App app.Build makes over a user configuration that already pins the fake
// helper (so setup never asks the code-signing tool for a Team ID) and a fake API serving
// setupPolicy, with the approval service over the fake and the clock's waits. It returns the
// path of the configuration file.
func setupApp(t *testing.T, f *helpertest.Fake, clock *setupWait) (*app.App, string) {
	t.Helper()
	root := t.TempDir()
	dirs := &config.Dirs{System: filepath.Join(root, "etc"), User: filepath.Join(root, "user"),
		State: filepath.Join(root, "state"), Logs: filepath.Join(root, "logs")}
	if err := os.MkdirAll(dirs.User, 0o700); err != nil {
		t.Fatal(err)
	}
	body := `{
  "contexts": {"test": {"tailnetId": "` + apitest.Tailnet + `", "credentials": {"read": {"provider": "env"}}}},
  "gate": {"approver": {"kind": "touchid", "teamId": "` + pendingTeam + `", "keySetHash": "` + f.PinnedHash() + `"}},
}`
	path := filepath.Join(dirs.User, config.FileName)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := apitest.New(t)
	fake.ServeDetails(apitest.DetailsOK(setupPolicy, `"e1"`, nil, nil))
	env := map[string]string{creds.EnvClientID: apitest.ClientID, creds.EnvClientSecret: apitest.ClientSecret}
	a, err := app.Build(context.Background(), app.Options{
		Dirs: dirs, Stat: func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
		Getenv:      func(k string) string { return env[k] },
		API:         api.Options{BaseURL: fake.URL(), Sleep: func(context.Context, time.Duration) error { return nil }},
		NewLauncher: f.Factory(),
	})
	if err != nil {
		t.Fatal(err)
	}
	a.Approval.Close()
	a.Approval = approval.New(approval.Options{NewLauncher: f.Factory(), Timing: pendingTiming, After: clock.after})
	t.Cleanup(a.Approval.Close)
	return a, path
}

// setup_writes over a real MCP session: the call that starts the setup answers setup_pending
// after the MCP wait and leaves the window open; the same tool with check reports it still open
// and starts no second helper; when the window is closed the check says how it ended and the
// configuration is as it was.
func TestMCPSetupWritesPendingThenCheck(t *testing.T) {
	f := helpertest.New(t, helpertest.SetupHolds)
	f.Refusal = "cancelled"
	clock := &setupWait{}
	a, path := setupApp(t, f, clock)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cs := connect(t, a, Options{Profile: "core"})
	started := structured(t, callTool(t, cs, "setup_writes", map[string]any{"tags": []string{"tag:b", "tag:a"}}))
	if started["status"] != "setup_pending" {
		t.Fatalf("setup_writes = %v, want setup_pending", started)
	}
	if tags, _ := started["tags"].([]any); len(tags) != 2 || tags[0] != "tag:a" || tags[1] != "tag:b" {
		t.Errorf("tags = %v, want the chosen tags sorted", started["tags"])
	}
	if msg, _ := started["message"].(string); !strings.Contains(msg, "check") {
		t.Errorf("message = %q, want it to say how to check", msg)
	}
	if !clock.askedFor(approval.SetupPending) {
		t.Errorf("the call did not wait approval.SetupPending (%v) before it answered", approval.SetupPending)
	}
	checked := structured(t, callTool(t, cs, "setup_writes", map[string]any{"check": true}))
	if checked["status"] != "setup_pending" {
		t.Errorf("setup_writes with check while the window is open = %v, want setup_pending", checked)
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(f.Launches()) == 0 {
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := f.Launches(); !slices.Equal(got, []approver.Mode{approver.ModeSetup}) {
		t.Errorf("launches = %v, want the one setup the first call started", got)
	}
	a.Approval.Close()
	res := callTool(t, cs, "setup_writes", map[string]any{"check": true})
	if !res.IsError || errorCode(t, res) != string(tkerr.ApprovalDenied) {
		t.Errorf("setup_writes with check after the window was closed = %s, want %s", text(res, 0), tkerr.ApprovalDenied)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("the configuration changed although the setup never finished")
	}
}
