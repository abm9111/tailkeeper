package docsgen

import (
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tools"
)

// A setup tool's entry says that it changes this machine and is for macOS; no other tool's
// does.
func TestMarkdownSaysASetupToolChangesThisMachine(t *testing.T) {
	reg := registry.New()
	tools.Register(reg)
	md := Markdown(reg)
	const line = "- Changes this machine's configuration; macOS only.\n"
	start := strings.Index(md, "### `setup_writes`")
	if start < 0 {
		t.Fatal("setup_writes has no entry in the generated tools document")
	}
	entry := md[start:]
	if next := strings.Index(entry[1:], "\n### "); next >= 0 {
		entry = entry[:next+1]
	}
	if !strings.Contains(entry, line) {
		t.Errorf("the setup_writes entry lacks %q:\n%s", line, entry)
	}
	if n := strings.Count(md, line); n != 1 {
		t.Errorf("%d entries carry %q, want exactly one", n, line)
	}
}
