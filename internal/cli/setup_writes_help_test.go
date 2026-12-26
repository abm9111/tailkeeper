package cli

import (
	"strings"
	"testing"
)

// Only the MCP tool answers setup_pending: the command line waits until the setup ends
// (app.SetupWrites returns early only to an MCP caller). So the help of
// `tailkeeper setup writes` says that the command waits, and names setup_pending only as the
// answer over MCP, while the tool's own summary, which an MCP host lists as the tool's
// description, keeps the words that tell an agent to call again with check.
func TestSetupWritesHelpSaysTheCLIWaits(t *testing.T) {
	h := newHarness(t, nil)
	if code := h.run("setup", "writes", "--help"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	help := h.err.String() + h.out.String()
	if !strings.Contains(help, "On the command line it waits until setup ends") {
		t.Errorf("help does not say the command line waits until setup ends:\n%s", help)
	}
	overMCP, pending := strings.Index(help, "Over MCP it returns setup_pending"), strings.Index(help, "setup_pending")
	if pending < 0 || overMCP != pending-len("Over MCP it returns ") {
		t.Errorf("help names setup_pending as something other than the answer over MCP:\n%s", help)
	}
	if strings.Contains(help, "opens the helper's setup window and returns setup_pending") {
		t.Errorf("help still promises setup_pending as the command's own answer:\n%s", help)
	}
	tool, ok := newRegistry().Get("setup_writes")
	if !ok {
		t.Fatal("setup_writes is not registered")
	}
	const mcpWords = "returns setup_pending; call again with check to see how it ended"
	if !strings.Contains(tool.Meta.Summary, mcpWords) {
		t.Errorf("the MCP tool description lost %q: %s", mcpWords, tool.Meta.Summary)
	}
}
