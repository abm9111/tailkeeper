//go:build !windows

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/plantest"
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

const unixDevice = "nAAAA11CNTRL"

func writeEnv(name string) string {
	switch name {
	case creds.EnvWriteClientID:
		return apitest.ClientID
	case creds.EnvWriteClientSecret:
		return apitest.ClientSecret
	}
	return ""
}

// writeFake serves the device the step reads and writes, with the tags the test
// gives it.
func writeFake(t *testing.T, tags []string) *apitest.Fake {
	t.Helper()
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(unixDevice, tags)
	return f
}

// stepFor is a one-step plan whose projection was taken from the tags the fake
// reports now.
func stepFor(t *testing.T, tags []string) plan.Plan {
	t.Helper()
	args, err := json.Marshal(map[string]any{"device": unixDevice, "tags": []string{"tag:b"}})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := plan.Canonical(tags)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := projection(tags)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := plan.Plan{
		Version: plan.Version, ID: "0123456789ab", Context: "p", TailnetID: apitest.Tailnet,
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now, Expires: now.Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: args,
			Precondition: plan.Precondition{Kind: "projection", Value: sum},
			PreImage:     pre, Undo: "restore_pre_image", Summary: "Set tags",
			Operations: []string{"POST " + api.Path("device/%s/tags", unixDevice)},
		}},
	}
	return p
}

func writeConfig(t *testing.T) *config.Loaded {
	t.Helper()
	state := t.TempDir()
	return &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"p": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}},
				},
			}},
		},
		Dirs: config.Dirs{State: state, Logs: state},
	}
}

func writeOptions(f *apitest.Fake) api.Options {
	return api.Options{BaseURL: f.URL(), Sleep: func(context.Context, time.Duration) error { return nil }}
}

// A write whose 5xx answer was lost but that landed anyway is outcome_unknown
// that says it landed, and names the underlying code: only a read can say, and it
// did.
func TestWriteFailureSaysTheChangeLanded(t *testing.T) {
	f := writeFake(t, []string{"tag:a"})
	f.Handle(http.MethodPost, api.Path("device/%s/tags", unixDevice), func(w http.ResponseWriter, _ *http.Request) {
		f.SetDevice(unixDevice, []string{"tag:b"})
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"message":"temporarily unavailable"}`))
	})
	p := stepFor(t, []string{"tag:a"})
	r := runStep(context.Background(), writeConfig(t), p, writeEnv, writeOptions(f))
	if r.Status != plan.StatusOutcomeUnknown {
		t.Fatalf("result = %+v, want outcome_unknown", r)
	}
	if !strings.Contains(r.Detail, "landed") || strings.Contains(r.Detail, "did not land") {
		t.Errorf("detail = %q, want it to say the change landed", r.Detail)
	}
	if !strings.Contains(r.Detail, string(tkerr.UpstreamUnavailable)) {
		t.Errorf("detail = %q, want the underlying code", r.Detail)
	}
}

// A 5xx the read-back shows did not change anything says so, rather than leaving
// the owner to guess.
func TestWriteFailureSaysTheChangeDidNotLand(t *testing.T) {
	f := writeFake(t, []string{"tag:a"})
	f.JSON("POST", api.Path("device/%s/tags", unixDevice), http.StatusServiceUnavailable, `{"message":"temporarily unavailable"}`)
	p := stepFor(t, []string{"tag:a"})
	r := runStep(context.Background(), writeConfig(t), p, writeEnv, writeOptions(f))
	if r.Status != plan.StatusOutcomeUnknown || !strings.Contains(r.Detail, "did not land") {
		t.Fatalf("result = %+v, want outcome_unknown saying it did not land", r)
	}
	if !strings.Contains(r.Detail, string(tkerr.UpstreamUnavailable)) {
		t.Errorf("detail = %q, want the underlying code", r.Detail)
	}
}

// A read-back that fails says it could not be read back, and why: it must not
// claim the change landed or that it did not.
func TestWriteFailureSaysItCouldNotBeReadBack(t *testing.T) {
	f := writeFake(t, []string{"tag:a"})
	reads := 0
	f.Handle(http.MethodGet, api.Path("device/%s", unixDevice), func(w http.ResponseWriter, _ *http.Request) {
		reads++
		if reads > 1 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"message":"bad gateway"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + unixDevice + `","tags":["tag:a"]}`))
	})
	f.JSON("POST", api.Path("device/%s/tags", unixDevice), http.StatusServiceUnavailable, `{"message":"temporarily unavailable"}`)
	p := stepFor(t, []string{"tag:a"})
	r := runStep(context.Background(), writeConfig(t), p, writeEnv, writeOptions(f))
	if r.Status != plan.StatusOutcomeUnknown || !strings.Contains(r.Detail, "could not be read back") {
		t.Fatalf("result = %+v, want outcome_unknown saying it could not be read back", r)
	}
	if !strings.Contains(r.Detail, string(tkerr.UpstreamUnavailable)) {
		t.Errorf("detail = %q, want the underlying code", r.Detail)
	}
}

// A 2xx whose read-back fails is outcome_unknown with the code that failed, not a
// bare sentence: the owner can tell a timeout from a refusal.
func TestReadBackFailureNamesItsCode(t *testing.T) {
	f := writeFake(t, []string{"tag:a"})
	reads := 0
	f.Handle(http.MethodGet, api.Path("device/%s", unixDevice), func(w http.ResponseWriter, _ *http.Request) {
		reads++
		if reads > 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message":"temporarily unavailable"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + unixDevice + `","tags":["tag:a"]}`))
	})
	p := stepFor(t, []string{"tag:a"})
	r := runStep(context.Background(), writeConfig(t), p, writeEnv, writeOptions(f))
	if r.Status != plan.StatusOutcomeUnknown || !strings.Contains(r.Detail, "read-back") {
		t.Fatalf("result = %+v, want outcome_unknown naming the read-back", r)
	}
	if !strings.Contains(r.Detail, string(tkerr.UpstreamUnavailable)) {
		t.Errorf("detail = %q, want the underlying code", r.Detail)
	}
}

// The child's own intent line comes before its request: when the log refuses it,
// nothing is sent, whatever the parent recorded.
func TestChildStopsWhenItsOwnIntentLineCannotBeWritten(t *testing.T) {
	f := writeFake(t, []string{"tag:a"})
	state := t.TempDir()
	key := plantest.NewKeyIn(t, state)
	cfg := writeConfig(t)
	cfg.Config.Gate = config.Gate{AllowedSigners: key.Allowed(t, "owner@example.com", signer.NamespacePlan), SSHKeygen: key.Keygen}
	log, err := audit.Open(cfg.AuditPath(), nil)
	if err != nil {
		t.Fatal(err)
	}
	st := plan.Store{Dir: filepath.Join(state, "plans")}
	p := stepFor(t, []string{"tag:a"})
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	body, err := SealedBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Keygen{Path: key.Keygen}.Sign(context.Background(), key.Path, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSignature(p.ID, sig); err != nil {
		t.Fatal(err)
	}
	seq, hash, err := log.AppendRecord("write_intent", map[string]any{"plan": p.ID, "digest": p.Digest})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntent(p.ID, plan.IntentRecord{Seq: seq, Hash: hash}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.AuditPath(), 0o400); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(cfg.AuditPath(), 0o600) }()
	r := RunChildWith(context.Background(), cfg, st, p.ID, writeEnv, writeOptions(f))
	if r.Status != plan.StatusFailed || r.Detail != string(tkerr.AuditUnavailable) {
		t.Fatalf("result = %+v, want failed audit_unavailable", r)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("%d writes, want 0: no line, no request", len(f.Writes()))
	}
}

// The child sees the allowlisted environment and nothing else, whatever the
// parent holds.
func TestExecSpawnerKeepsOnlyTheAllowlistedEnvironment(t *testing.T) {
	t.Setenv("TAILKEEPER_READ_CLIENT_SECRET", "test-client-secret")
	t.Setenv("TAILKEEPER_PRIVACY_KEY", "0000")
	self := filepath.Join(t.TempDir(), "self.sh")
	if err := os.WriteFile(self, []byte("#!/bin/sh\nenv\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, _, err := execSpawner(context.Background(), nil, self, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if !strings.Contains(got, "PATH=") || !strings.Contains(got, "TAILKEEPER_REEXEC=1") {
		t.Errorf("the child environment lacks PATH or the re-execution marker: %q", got)
	}
	for _, unwanted := range []string{"TAILKEEPER_READ_CLIENT_SECRET", "TAILKEEPER_PRIVACY_KEY"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("the child environment carries %s: %q", unwanted, got)
		}
	}
}

// A child that floods its output is cut at the caps, and the parent's buffers stay
// bounded.
func TestExecSpawnerCapsItsOutput(t *testing.T) {
	self := filepath.Join(t.TempDir(), "self.sh")
	script := "#!/bin/sh\ni=0\nwhile [ $i -lt 2000 ]; do printf '%0100d' 0; i=$((i+1)); done\nprintf 'error' >&2\n"
	if err := os.WriteFile(self, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := execSpawner(context.Background(), nil, self, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > maxChildStdout {
		t.Errorf("stdout is %d bytes, want at most %d", len(out), maxChildStdout)
	}
	if len(errOut) > maxChildStderr {
		t.Errorf("stderr is %d bytes, want at most %d", len(errOut), maxChildStderr)
	}
	if len(out) == 0 {
		t.Error("stdout was cut to nothing")
	}
	if strings.TrimSpace(string(errOut)) != "error" {
		t.Errorf("stderr = %q, want the child's error", errOut)
	}
}

// Cancelling the parent ends the child's whole process group: a grandchild left
// holding the pipe must not make the parent wait out its own sleep.
func TestExecSpawnerKillsTheWholeProcessGroup(t *testing.T) {
	self := filepath.Join(t.TempDir(), "self.sh")
	if err := os.WriteFile(self, []byte("#!/bin/sh\nsleep 5 &\nwait\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		_, _, _ = execSpawner(ctx, nil, self, nil)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the parent waited for the child's grandchild: the process group was not killed")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("the spawner returned after %s, want the group killed at once", elapsed)
	}
}
