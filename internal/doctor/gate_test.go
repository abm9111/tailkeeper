package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/config"
)

// The two keys a gate fixture lists: one security key, which earns presence, and
// one software key, which earns only session.
const (
	gateSKSigner   = `alice namespaces="tailkeeper-plan" sk-ssh-ed25519@openssh.com AAAA`
	gateSoftSigner = `bob namespaces="tailkeeper-plan" ssh-ed25519 AAAA`
)

// fakeVersion is the OpenSSH line the tests give the version seam, so that no test
// runs a binary from the host.
const fakeVersion = "OpenSSH_9.9p1, LibreSSL 3.3.6"

// withFakeSSHVersion replaces the version seam for one test.
func withFakeSSHVersion(t *testing.T, out string, err error) {
	t.Helper()
	old := sshVersionFn
	sshVersionFn = func(context.Context, string) (string, error) { return out, err }
	t.Cleanup(func() { sshVersionFn = old })
}

// gateFixture builds an app with a gate configured, a write client record the fake
// API serves, and every path under one temporary directory. A test changes what it
// needs and asks Run for the rows.
type gateFixture struct {
	f     *apitest.Fake
	a     *app.App
	dir   string
	state string
	plans string
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	dir := t.TempDir()
	keygen := filepath.Join(dir, "ssh-keygen")
	if err := os.WriteFile(keygen, []byte("not run; the version seam stands in for it\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signers, []byte(gateSKSigner+"\n"+gateSoftSigner+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plans := filepath.Join(dir, "plans")
	if err := os.Mkdir(plans, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plans, "0123456789ab.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	f, a := newApp(t, allReadScopes(t))
	f.JSON("GET", keyPath, 200, `{"id":"test-client-id","keyType":"client"}`)
	f.JSON("GET", "/api/v2/tailnet/T1234CNTRL/keys/wclient", 200,
		`{"id":"wclient","keyType":"client","scopes":["devices:core"],"tags":["tag:tailkeeper"]}`)
	write := &config.Provider{Provider: "oidc", ClientID: "wclient"}
	a.Loaded = &config.Loaded{
		Source: config.SourceUser, Path: "/home/u/config.hujson",
		Dirs: config.Dirs{State: state},
		Config: config.Config{
			Gate: config.Gate{AllowedSigners: signers, SSHKeygen: keygen, PlansDir: plans},
			Contexts: map[string]config.Context{
				"test": {TailnetID: apitest.Tailnet, Credentials: config.Credentials{Write: write}},
			},
		},
	}
	a.Context = "test"
	return &gateFixture{f: f, a: a, dir: dir, state: state, plans: plans}
}

func (g *gateFixture) signers(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(g.a.Loaded.Config.Gate.AllowedSigners, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (g *gateFixture) provider(t *testing.T, p *config.Provider) {
	t.Helper()
	a := g.a.Loaded.Config.Contexts["test"]
	a.Credentials.Write = p
	g.a.Loaded.Config.Contexts["test"] = a
}

func (g *gateFixture) run() Report {
	return Run(context.Background(), Input{App: g.a, Now: now})
}

// TestTheGateChecksReportEveryGateRow is the table of gate rows: each case changes
// one part of a configured gate and the table says what the row must then read.
func TestTheGateChecksReportEveryGateRow(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)

	cases := []struct {
		name   string
		change func(t *testing.T, g *gateFixture)
		want   map[string]Status
		says   map[string]string
		// windows, when set, replaces want on Windows, which reports no POSIX modes.
		windows map[string]Status
	}{
		{
			name:   "a configured gate passes every row",
			change: func(*testing.T, *gateFixture) {},
			want: map[string]Status{
				"ssh-keygen": OK, "allowed_signers": OK, "write credential": OK,
				"write scopes": OK, "kill switch": OK, "plans directory": OK,
			},
			says: map[string]string{
				"ssh-keygen": fakeVersion, "allowed_signers": "hardware-backed",
				"write scopes": "devices:core", "plans directory": "0700",
			},
		},
		{
			name: "one software key warns, and asks for a hardware key",
			change: func(t *testing.T, g *gateFixture) {
				g.signers(t, gateSoftSigner+"\n")
			},
			want: map[string]Status{"allowed_signers": Warn},
			says: map[string]string{"allowed_signers": "presence"},
		},
		{
			name: "a line without namespaces fails the signer check",
			change: func(t *testing.T, g *gateFixture) {
				g.signers(t, "alice ssh-ed25519 AAAA\n")
			},
			want: map[string]Status{"allowed_signers": Fail},
			says: map[string]string{"allowed_signers": "namespaces"},
		},
		{
			name: "an extra scope on the write client warns",
			change: func(t *testing.T, g *gateFixture) {
				g.f.JSON("GET", "/api/v2/tailnet/T1234CNTRL/keys/wclient", 200,
					`{"id":"wclient","keyType":"client","scopes":["devices:core","policy_file"],"tags":["tag:tailkeeper"]}`)
			},
			want: map[string]Status{"write scopes": Warn},
			says: map[string]string{"write scopes": "policy_file"},
		},
		{
			name: "a write client with no tag warns",
			change: func(t *testing.T, g *gateFixture) {
				g.f.JSON("GET", "/api/v2/tailnet/T1234CNTRL/keys/wclient", 200,
					`{"id":"wclient","keyType":"client","scopes":["devices:core"]}`)
			},
			want: map[string]Status{"write scopes": Warn},
			says: map[string]string{"write scopes": "tag:tailkeeper"},
		},
		{
			name: "an exec write client cannot have its scopes listed here",
			change: func(t *testing.T, g *gateFixture) {
				g.provider(t, &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}})
			},
			want: map[string]Status{"write credential": OK, "write scopes": Info},
			says: map[string]string{"write scopes": "tag:tailkeeper"},
		},
		{
			name: "no write credential says writes are off",
			change: func(t *testing.T, g *gateFixture) {
				g.provider(t, nil)
			},
			want: map[string]Status{"write credential": Info, "write scopes": NA},
		},
		{
			name: "the kill switch being on stops writes",
			change: func(t *testing.T, g *gateFixture) {
				if err := os.WriteFile(filepath.Join(g.state, "DISABLED"), []byte("on\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			want: map[string]Status{"kill switch": Warn},
			says: map[string]string{"kill switch": "DISABLED"},
		},
		{
			name: "a plans directory other users can reach fails",
			change: func(t *testing.T, g *gateFixture) {
				if err := os.Chmod(g.plans, 0o755); err != nil {
					t.Fatal(err)
				}
			},
			want:    map[string]Status{"plans directory": Fail},
			windows: map[string]Status{"plans directory": Info},
			says:    map[string]string{"plans directory": "chmod 700"},
		},
		{
			name: "a keygen that is not there fails",
			change: func(t *testing.T, g *gateFixture) {
				if err := os.Remove(g.a.Loaded.Config.Gate.SSHKeygen); err != nil {
					t.Fatal(err)
				}
			},
			want: map[string]Status{"ssh-keygen": Fail},
			says: map[string]string{"ssh-keygen": "gate.sshKeygen"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateFixture(t)
			tc.change(t, g)
			r := g.run()
			want := tc.want
			if runtime.GOOS == "windows" && tc.windows != nil {
				want = tc.windows
			}
			for name, want := range want {
				if runtime.GOOS == "windows" && name == "plans directory" {
					want = Info // Windows reports no POSIX modes; the row says to check access by hand
				}
				if c := checkOf(t, r, name); c.Status != want {
					t.Errorf("%s = %+v, want status %s", name, c, want)
				}
			}
			for name, text := range tc.says {
				if runtime.GOOS == "windows" && name == "plans directory" {
					continue
				}
				if c := checkOf(t, r, name); !strings.Contains(c.Detail+" "+c.Hint, text) {
					t.Errorf("%s = %+v, want it to mention %q", name, c, text)
				}
			}
		})
	}
}

// A gate that names neither a write credential nor an allowed_signers file is not
// checked: every row says it was skipped, and none reads as a pass.
func TestAnUnconfiguredGateSkipsItsRows(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	f, a := newApp(t, allReadScopes(t))
	f.JSON("GET", keyPath, 200, `{"id":"test-client-id","keyType":"client"}`)
	r := Run(context.Background(), Input{App: a, Now: now})
	for _, name := range []string{"ssh-keygen", "allowed_signers", "write credential", "write scopes", "kill switch", "plans directory"} {
		if c := checkOf(t, r, name); c.Status != NA || !strings.Contains(c.Detail, "skipped") {
			t.Errorf("%s = %+v, want a skipped row", name, c)
		}
	}
}

// A version that cannot be read warns with the reason, and never with a value.
func TestAnUnreadableSSHVersionWarns(t *testing.T) {
	withFakeSSHVersion(t, "", errors.New("exit status 127"))
	g := newGateFixture(t)
	r := g.run()
	c := checkOf(t, r, "ssh-keygen")
	if c.Status != Warn || !strings.Contains(c.Detail, "version") || !strings.Contains(c.Detail, "exit status 127") {
		t.Errorf("ssh-keygen = %+v", c)
	}
}

// With no write provider the plans directory is still created and read: a person
// checks the gate before they provision the client.
func TestThePlansDirectoryIsCheckedWithoutAWriteProvider(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	g := newGateFixture(t)
	g.provider(t, nil)
	if err := os.WriteFile(filepath.Join(g.plans, "0123456789ab.used"), []byte("used\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := g.run()
	want := OK
	if runtime.GOOS == "windows" {
		want = Info // no POSIX modes to check
	}
	if c := checkOf(t, r, "plans directory"); c.Status != want {
		t.Errorf("plans directory = %+v, want %s for a private directory", c, want)
	}
}

// A plans file another user can read fails the directory row: a plan holds
// personal data (design §9.6).
func TestAPlanFileOpenToOtherUsersFailsThePlansRow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports no POSIX modes")
	}
	withFakeSSHVersion(t, fakeVersion, nil)
	g := newGateFixture(t)
	if err := os.Chmod(filepath.Join(g.plans, "0123456789ab.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := checkOf(t, g.run(), "plans directory")
	if c.Status != Fail || !strings.Contains(c.Detail, "0600") || !strings.Contains(c.Hint, "chmod 600") {
		t.Errorf("plans directory = %+v, want a failure naming the file mode", c)
	}
}

// A signer list group or others can write is no gate: the row fails, as reading
// it for a verification would.
func TestAllowedSignersOpenToOtherWritersFailsTheRow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports no POSIX modes")
	}
	withFakeSSHVersion(t, fakeVersion, nil)
	g := newGateFixture(t)
	if err := os.Chmod(g.a.Loaded.Config.Gate.AllowedSigners, 0o622); err != nil {
		t.Fatal(err)
	}
	c := checkOf(t, g.run(), "allowed_signers")
	if c.Status != Fail || !strings.Contains(c.Hint, "chmod") {
		t.Errorf("allowed_signers = %+v, want a failure with a chmod fix", c)
	}
}

// A dangling kill switch symlink is present: the row warns, as the gate stops.
func TestADanglingKillSwitchSymlinkWarns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses a symbolic link without a privilege")
	}
	withFakeSSHVersion(t, fakeVersion, nil)
	g := newGateFixture(t)
	if err := os.Symlink(filepath.Join(g.state, "missing"), filepath.Join(g.state, "DISABLED")); err != nil {
		t.Fatal(err)
	}
	c := checkOf(t, g.run(), "kill switch")
	if c.Status != Warn || !strings.Contains(c.Detail, "on") {
		t.Errorf("kill switch = %+v, want a warning that it is on", c)
	}
}

// A session minimum with no hardware signer is stated plainly: the prompt is not
// the barrier, the key is, and code running as the owner can use it.
func TestASessionMinimumWithNoHardwareKeyWarnsThatAnAgentCouldSign(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	g := newGateFixture(t)
	g.signers(t, gateSoftSigner+"\n")
	c := checkOf(t, g.run(), "allowed_signers")
	if c.Status != Warn {
		t.Fatalf("allowed_signers = %+v, want a warning", c)
	}
	for _, want := range []string{"escalation", "session", "agent with a shell", "verify-required", "ssh-agent"} {
		if !strings.Contains(c.Detail+" "+c.Hint, want) {
			t.Errorf("allowed_signers = %q / %q, want it to mention %q", c.Detail, c.Hint, want)
		}
	}
	// Raising both tiers to presence removes the sentence about an agent signing.
	g.a.Loaded.Config.Gate.MinAssurance = map[string]string{"escalation": "presence", "irreversible": "presence"}
	c = checkOf(t, g.run(), "allowed_signers")
	if strings.Contains(c.Detail, "agent with a shell") {
		t.Errorf("a presence minimum still warns that an agent could sign: %q", c.Detail)
	}
}

// The oidc row says what design §7.4 says: the exchange endpoint's scope narrowing
// is unverified, so the token is unscoped until it is.
func TestTheOIDCWriteRowSaysTheTokenIsUnscoped(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	g := newGateFixture(t)
	c := checkOf(t, g.run(), "write scopes")
	if c.Status != OK || !strings.Contains(c.Detail, "unscoped") {
		t.Fatalf("write scopes = %+v, want an ok row naming the unscoped token", c)
	}
}

// A log left under $XDG_STATE_HOME by an older release is named, with the setting
// that keeps it: silently reading a new, empty log would look like a clean chain.
func TestDoctorWarnsAboutAnOlderLogUnderXDGStateHome(t *testing.T) {
	withFakeSSHVersion(t, fakeVersion, nil)
	g := newGateFixture(t)
	stateHome := t.TempDir()
	old := filepath.Join(stateHome, "tailkeeper")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "audit.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := auditEnv
	auditEnv = func() (string, func(string) string) {
		return "linux", func(k string) string {
			if k == "XDG_STATE_HOME" {
				return stateHome
			}
			return ""
		}
	}
	t.Cleanup(func() { auditEnv = previous })
	c := checkOf(t, g.run(), "audit log path")
	if c.Status != Warn || !strings.Contains(c.Hint, "audit.file") || !strings.Contains(c.Detail, "audit.jsonl") {
		t.Fatalf("audit log path = %+v, want a warning naming the older log and audit.file", c)
	}
}

// The older-log check is a Linux check: another platform has no such path, and a
// log that is the configured one is not "older".
func TestTheOlderLogCheckAppliesOnlyOnLinuxAndOnlyWhenItDiffers(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "tailkeeper")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(old, "audit.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := auditEnv
	t.Cleanup(func() { auditEnv = previous })
	for _, goos := range []string{"darwin", "windows", "linux"} {
		auditEnv = func() (string, func(string) string) {
			return goos, func(k string) string {
				if k == "XDG_STATE_HOME" {
					return dir
				}
				return ""
			}
		}
		got, ok := oldAuditPath("/somewhere/else/audit.jsonl")
		if wantFound := goos == "linux"; ok != wantFound || (ok && got != path) {
			t.Errorf("on %s: oldAuditPath = %q, %v; want found %v", goos, got, ok, wantFound)
		}
		if _, ok := oldAuditPath(path); ok {
			t.Errorf("on %s: the configured log is reported as an older one", goos)
		}
	}
}
