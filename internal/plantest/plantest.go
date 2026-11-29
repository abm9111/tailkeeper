// Package plantest holds the fixtures the write path's tests share: an SSH signing
// key, its allowed_signers file, and a sealed plan that names them. It is imported
// by tests only and is linked into no binary. Its callers' files carry
// //go:build !windows: the write path needs private files and ssh-keygen, and this
// slice does not support plans on Windows.
package plantest

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/plan"
)

// Keygen returns /usr/bin/ssh-keygen. When it is missing the test fails if CI is
// set, because a runner that cannot sign proves nothing about the signature, and
// skips on a developer's machine that has no OpenSSH client.
func Keygen(t *testing.T) string {
	t.Helper()
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("/usr/bin/ssh-keygen is not installed and CI is set, so this test proves nothing: %v", err)
		}
		t.Skip("/usr/bin/ssh-keygen is not installed")
	}
	return keygen
}

// Key is a signing key made for one test. The private key lives only in the test's
// temporary directory and is never committed.
type Key struct {
	Keygen  string // the ssh-keygen binary
	Path    string // the private key
	PubLine string // its public key, one line, as ssh-keygen wrote it
	Dir     string // the key's directory
}

// NewKey generates an ed25519 key in a directory of the test's own, with the fixed
// argv ssh-keygen takes.
func NewKey(t *testing.T) Key {
	t.Helper()
	return NewKeyIn(t, t.TempDir())
}

// NewKeyIn is NewKey in dir, for a test that needs the key beside a configuration.
func NewKeyIn(t *testing.T, dir string) Key {
	t.Helper()
	keygen := Keygen(t)
	path := filepath.Join(dir, "id_ed25519")
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil { //nolint:gosec // G204: the binary is the test's ssh-keygen and the arguments are fixed
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(path + ".pub") //nolint:gosec // G304: the path is the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return Key{Keygen: keygen, Path: path, PubLine: strings.TrimSpace(string(pub)), Dir: dir}
}

// Allowed writes an allowed_signers file naming this key for the namespaces, and
// returns its path.
func (k Key) Allowed(t *testing.T, principal, namespaces string) string {
	t.Helper()
	path := filepath.Join(k.Dir, "allowed_signers")
	line := principal + ` namespaces="` + namespaces + `" ` + k.PubLine + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Sealed is the canonical plan as it is saved: with its digest, and without an
// approval or a result, which are written beside it.
func Sealed(t *testing.T, p plan.Plan) ([]byte, error) {
	t.Helper()
	q := p
	q.Approval, q.Results = nil, nil
	return plan.Canonical(q)
}

// Plan is a sealed one-step device_set_tags plan for the device and tags, made at
// now, for the plans directory's owner. Callers may change fields before they seal
// it themselves; this one is ready to save.
func Plan(t *testing.T, id, device string, tags []string, now time.Time) plan.Plan {
	t.Helper()
	args, err := json.Marshal(map[string]any{"device": device, "tags": tags})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := plan.Canonical([]string{})
	if err != nil {
		t.Fatal(err)
	}
	p := plan.Plan{
		Version: plan.Version, ID: id, Context: "p", TailnetID: "T1234CNTRL",
		Requester: plan.Requester{Kind: "cli", Client: "tailkeeper"},
		Created:   now.UTC(), Expires: now.UTC().Add(time.Hour), EffectiveTier: "escalation", Flags: []string{},
		Steps: []plan.Step{{
			Tool: "device_set_tags", Effects: []string{"access_grant"}, Tier: "escalation", Credential: "write",
			Scopes: []string{"devices:core"}, Args: args,
			Precondition: plan.Precondition{Kind: "projection", Value: "sha256:00"},
			PreImage:     pre, Undo: "restore_pre_image", Summary: "Set tags on " + device,
			Operations: []string{"POST /api/v2/device/" + device + "/tags"},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		t.Fatal(err)
	}
	return p
}
