package mcpserver

import (
	"context"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/platform"
)

// profileHas reports whether a server of profile advertises the tool.
func profileHas(t *testing.T, profile, name string) bool {
	t.Helper()
	res, err := connect(t, newApp(t, nil), Options{Profile: profile}).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == name {
			return true
		}
	}
	return false
}

// The setup tool is listed by core and full on a Mac, never by reads, and never elsewhere.
func TestSetupToolIsListedOverMCPOnlyOnMac(t *testing.T) {
	for _, c := range []struct {
		profile string
		want    bool
	}{{"reads", false}, {"core", platform.TouchID}, {"full", platform.TouchID}} {
		if got := profileHas(t, c.profile, "setup_writes"); got != c.want {
			t.Errorf("the %s profile advertises setup_writes: %v, want %v", c.profile, got, c.want)
		}
	}
}

// setup_writes changes this machine's configuration, so it is not annotated as the read it
// is for Tailscale: not read-only, not idempotent, and not destructive. Its neighbours stay
// reads.
func TestSetupToolIsNotReadOnly(t *testing.T) {
	a := newApp(t, nil)
	setup, ok := a.Registry.Get("setup_writes")
	if !ok {
		t.Fatal("setup_writes is not registered")
	}
	d, err := Describe(setup)
	if err != nil {
		t.Fatal(err)
	}
	an := d.Annotations
	if an == nil || an.ReadOnlyHint || an.IdempotentHint || an.DestructiveHint == nil || *an.DestructiveHint || an.OpenWorldHint == nil || *an.OpenWorldHint {
		t.Errorf("setup_writes annotations = %+v, want not read-only, not idempotent, not destructive, not open-world", an)
	}
	acl, _ := a.Registry.Get("acl_get")
	read, err := Describe(acl)
	if err != nil {
		t.Fatal(err)
	}
	if read.Annotations == nil || !read.Annotations.ReadOnlyHint || !read.Annotations.IdempotentHint {
		t.Errorf("acl_get annotations = %+v, want a read-only, idempotent read", read.Annotations)
	}
}

// A call to a setup tool the server does not advertise says why: off a Mac the helper cannot
// run, and on one the reads profile does not list it.
func TestHiddenReasonNamesMacForTheSetupTool(t *testing.T) {
	a := newApp(t, nil)
	setup, ok := a.Registry.Get("setup_writes")
	if !ok {
		t.Fatal("setup_writes is not registered")
	}
	reason := hiddenReason(setup.Meta, Options{Profile: "core"}, writeRoute{})
	if !platform.TouchID {
		if reason != "the Touch ID helper works on macOS only" {
			t.Errorf("reason = %q, want it to say the helper works on macOS only", reason)
		}
	} else if !strings.Contains(reason, "core") {
		t.Errorf("reason = %q on a Mac, want the profile sentence", reason)
	}
	res := callTool(t, connect(t, a, Options{Profile: "reads"}), "setup_writes", map[string]any{"check": true})
	if !res.IsError || !strings.Contains(text(res, 0), "tool_hidden") {
		t.Errorf("setup_writes in the reads profile = %s, want tool_hidden", text(res, 0))
	}
}
