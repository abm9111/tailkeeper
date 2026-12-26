package tools_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// setupStub is an Env whose SetupWrites records the requests it gets and answers with
// result. A test of a request the tool must refuse checks that none arrived.
type setupStub struct {
	env      *registry.Env
	requests []registry.SetupWritesRequest
}

func newSetupStub(result registry.SetupWritesResult) *setupStub {
	s := &setupStub{env: &registry.Env{}}
	s.env.SetupWrites = func(_ context.Context, req registry.SetupWritesRequest) (registry.SetupWritesResult, error) {
		s.requests = append(s.requests, req)
		return result, nil
	}
	return s
}

// A setup is a tool of this machine's configuration and of nothing in the tailnet: a read
// tool of the core profile with the policy read, flagged as a setup tool.
func TestSetupToolIsDeclaredAsASetupTool(t *testing.T) {
	tool, ok := newRegistry(t).Get("setup_writes")
	if !ok {
		t.Fatal("setup_writes is not registered")
	}
	m := tool.Meta
	if m.Area != "setup" || m.Verb != "writes" || m.Tier != registry.TierRead || m.Credential != registry.CredRead || !m.CoreOnly || !m.Setup {
		t.Errorf("meta = %+v, want a core-only read tool of area setup, verb writes, flagged Setup", m)
	}
	if len(m.Operations) != 1 || m.Operations[0] != "GET /tailnet/{tailnet}/acl" {
		t.Errorf("operations = %v, want the one policy read", m.Operations)
	}
	if !strings.Contains(m.Summary, "setup_pending") || !strings.Contains(m.Summary, "check") {
		t.Errorf("summary %q does not say how a setup is polled", m.Summary)
	}
}

// The tags are normalised before the surface is asked: sorted, without repeats, one per
// comma-separated part.
func TestSetupToolNormalisesTags(t *testing.T) {
	stub := newSetupStub(registry.SetupWritesResult{Status: "setup_pending", Message: "The setup window is open."})
	out, err := call(t, newRegistry(t), stub.env, "setup_writes", `{"tags":["tag:b","tag:a, tag:c","tag:a"]}`)
	if err != nil {
		t.Fatalf("setup_writes: %v", err)
	}
	if len(stub.requests) != 1 || strings.Join(stub.requests[0].Tags, " ") != "tag:a tag:b tag:c" || stub.requests[0].Check {
		t.Fatalf("requests = %+v, want one for tag:a tag:b tag:c with no check", stub.requests)
	}
	var got struct {
		Status          string `json:"status"`
		Message         string `json:"message"`
		RestartRequired bool   `json:"restartRequired"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "setup_pending" || got.Message != "The setup window is open." || got.RestartRequired {
		t.Errorf("output = %s, want the surface's answer", out)
	}
}

// The tool says what the surface answered, restart notice included.
func TestSetupToolAnswersWhatTheSurfaceReturns(t *testing.T) {
	stub := newSetupStub(registry.SetupWritesResult{
		Status: "configured", Tags: []string{"tag:a"}, Message: "Setup finished.", RestartRequired: true,
	})
	out, err := call(t, newRegistry(t), stub.env, "setup_writes", `{"check":true}`)
	if err != nil {
		t.Fatalf("setup_writes: %v", err)
	}
	for _, want := range []string{`"status":"configured"`, `"tags":["tag:a"]`, `"message":"Setup finished."`, `"restartRequired":true`} {
		if !strings.Contains(out, want) {
			t.Errorf("output %s lacks %s", out, want)
		}
	}
}

// A request that names no tags, too many, or a tag the helper's parser refuses is
// validation_failed before the surface is asked, so no window opens for it.
func TestSetupToolRefusesBadTags(t *testing.T) {
	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = "tag:t" + strings.Repeat("a", i+1)
	}
	tooMany, err := json.Marshal(map[string]any{"tags": seventeen})
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string]string{
		"no tags":            `{}`,
		"an empty list":      `{"tags":[]}`,
		"seventeen tags":     string(tooMany),
		"an uppercase tag":   `{"tags":["tag:A"]}`,
		"no name":            `{"tags":["tag:"]}`,
		"a space":            `{"tags":["tag:a b"]}`,
		"a name of 65":       `{"tags":["tag:` + strings.Repeat("a", 65) + `"]}`,
		"no tag: prefix":     `{"tags":["a"]}`,
		"a good tag and not": `{"tags":["tag:a","TAG:b"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			stub := newSetupStub(registry.SetupWritesResult{Status: "setup_pending"})
			_, err := call(t, newRegistry(t), stub.env, "setup_writes", args)
			if code(err) != tkerr.ValidationFailed {
				t.Fatalf("err = %v, want validation_failed", err)
			}
			if len(stub.requests) != 0 {
				t.Errorf("the surface was asked %d times for a request the tool refuses", len(stub.requests))
			}
		})
	}
}

// A check reads the state of a setup that is running or finished, so it names no tags and is
// not held to the tag rules.
func TestSetupToolCheckNeedsNoTags(t *testing.T) {
	for _, args := range []string{`{"check":true}`, `{"check":true,"tags":["TAG:BAD"]}`} {
		stub := newSetupStub(registry.SetupWritesResult{Status: "setup_pending", Message: "still open"})
		if _, err := call(t, newRegistry(t), stub.env, "setup_writes", args); err != nil {
			t.Fatalf("%s: %v", args, err)
		}
		if len(stub.requests) != 1 || !stub.requests[0].Check || len(stub.requests[0].Tags) != 0 {
			t.Errorf("%s: requests = %+v, want one check with no tags", args, stub.requests)
		}
	}
}

// A surface that has no setup (the child's, or a bare test's) is a tailkeeper bug, not a
// refusal the caller can act on.
func TestSetupToolWithoutAServiceIsInternal(t *testing.T) {
	_, err := call(t, newRegistry(t), &registry.Env{}, "setup_writes", `{"tags":["tag:a"]}`)
	if code(err) != tkerr.Internal {
		t.Fatalf("err = %v, want internal_error", err)
	}
}
