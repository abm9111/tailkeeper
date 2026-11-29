//go:build !windows

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A log the owner names explicitly does not make tailkeeper change the mode of the
// directory it sits in: that directory is the owner's, and may hold other files.
func TestOpenExplicitLeavesAnExistingDirectoryModeAlone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "owner's logs")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	log, err := OpenExplicit(path, time.Now)
	if err != nil {
		t.Fatalf("OpenExplicit: %v", err)
	}
	if log.Path() != path {
		t.Errorf("Path = %q, want %q", log.Path(), path)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o755 {
		t.Errorf("the directory is %04o, want 0755: OpenExplicit changed the owner's directory", got)
	}
	lf, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := lf.Mode().Perm(); got != 0o600 {
		t.Errorf("the log is %04o, want 0600", got)
	}
	if err := log.Append("read", map[string]any{"tool": "devices_list"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
}

// A directory tailkeeper creates for its own log is private, and Open still
// tightens a directory that existed before it.
func TestOpenStillTightensItsOwnDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tailkeeper")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "audit.jsonl"), time.Now); err != nil {
		t.Fatalf("Open: %v", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o700 {
		t.Errorf("the log directory is %04o, want 0700", got)
	}
}
