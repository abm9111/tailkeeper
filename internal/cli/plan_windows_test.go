//go:build windows

package cli

import (
	"strings"
	"testing"
)

// Plans need private files, which this slice does not support on Windows: the plan
// commands and the tag write refuse with a message that says so. Help still works.
func TestWindowsRefusesPlansAndTagWrites(t *testing.T) {
	h := newHarness(t, nil)
	if code := h.run("plan", "status", "0123456789ab"); code != 1 || !strings.Contains(h.err.String(), "Windows") {
		t.Errorf("plan status: exit %d, stderr %q, want an unsupported message", code, h.err)
	}
	h.out.Reset()
	h.err.Reset()
	if code := h.run("plan", "--help"); code != 0 || !strings.Contains(h.out.String(), "prune") {
		t.Errorf("plan --help: exit %d, stdout %q, want the command list", code, h.out)
	}
	h.out.Reset()
	h.err.Reset()
	if code := h.run("devices", "set-tags", "nAAAA11CNTRL", "--tags", "tag:a"); code != 1 || !strings.Contains(h.err.String(), "Windows") {
		t.Errorf("devices set-tags: exit %d, stderr %q, want an unsupported message", code, h.err)
	}
}
