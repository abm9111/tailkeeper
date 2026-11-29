package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// configWithContext is one read-only context plus body inside the top-level object.
func configWithContext(body string) []byte {
	return []byte(`{"contexts":{"p":{"tailnetId":"T1234CNTRL","credentials":{"read":{"provider":"env"}}}}` + body + `}`)
}

// testAbs is p, an absolute slash path, made absolute on this platform: Windows needs a drive.
func testAbs(p string) string {
	if runtime.GOOS == "windows" {
		return `C:` + filepath.FromSlash(p)
	}
	return p
}

// jsonString is s quoted for a JSON document.
func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// configWithWrite is the same context with a write provider.
func configWithWrite(write string) []byte {
	return []byte(`{"contexts":{"p":{"tailnetId":"T1234CNTRL","credentials":{"read":{"provider":"env"},"write":` + write + `}}}}`)
}

// The write class holds a secret used by a child, so it accepts only the providers
// that keep it out of the resident process: exec and oidc.
func TestWriteProviderEnvAndFileRefused(t *testing.T) {
	abs, err := json.Marshal(filepath.Join(t.TempDir(), "write.env"))
	if err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]string{
		"env":  `{"provider":"env"}`,
		"file": `{"provider":"file","path":` + string(abs) + `}`,
	} {
		_, err := Parse(configWithWrite(write))
		e, ok := tkerr.As(err)
		if !ok || e.Code != tkerr.ConfigInvalid || !strings.Contains(e.Message, "must be exec or oidc") {
			t.Errorf("%s: err = %v, want config_invalid saying the write provider must be exec or oidc", name, err)
		}
	}
	for name, c := range map[string]struct{ write, provider string }{
		"exec": {`{"provider":"exec","command":[` + jsonString(t, testAbs("/usr/bin/env")) + `,"--"]}`, "exec"},
		"oidc": {`{"provider":"oidc","clientId":"test-client-id"}`, "oidc"},
	} {
		cfg, err := Parse(configWithWrite(c.write))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		w := cfg.Contexts["p"].Credentials.Write
		if w == nil || w.Provider != c.provider {
			t.Errorf("%s: write provider = %+v, want %s", name, w, c.provider)
		}
	}
}

// gate.minAssurance may name only the levels this slice can check: presence and
// session. A lower level would weaken escalation and irreversible approvals.
func TestMinAssuranceBelowSessionRefused(t *testing.T) {
	for _, level := range []string{AssurancePresence, AssuranceSession} {
		c, err := Parse(configWithContext(`,"gate":{"minAssurance":{"escalation":"` + level + `"}}`))
		if err != nil {
			t.Fatalf("%s: %v", level, err)
		}
		if got := c.Gate.MinAssurance["escalation"]; got != level {
			t.Errorf("minAssurance.escalation = %q, want %q", got, level)
		}
	}
	for _, level := range []string{"identity", "host", "automation", "sessions"} {
		_, err := Parse(configWithContext(`,"gate":{"minAssurance":{"escalation":"` + level + `"}}`))
		e, ok := tkerr.As(err)
		if !ok || e.Code != tkerr.ConfigInvalid || !strings.Contains(e.Message, "must be presence or session") {
			t.Errorf("%s: err = %v, want config_invalid saying the level must be presence or session", level, err)
		}
	}
}

// Every gate path is absolute: a relative one would be read from whatever
// directory tailkeeper happens to run in.
func TestGatePathsMustBeAbsolute(t *testing.T) {
	for name, body := range map[string]string{
		"allowedSigners": `"allowedSigners":"allowed_signers"`,
		"sshKeygen":      `"sshKeygen":"ssh-keygen"`,
		"plansDir":       `"plansDir":"plans"`,
	} {
		_, err := Parse(configWithContext(`,"gate":{` + body + `}`))
		e, ok := tkerr.As(err)
		if !ok || e.Code != tkerr.ConfigInvalid || !strings.Contains(e.Message, "must be an absolute path") {
			t.Errorf("%s: err = %v, want config_invalid saying the path must be absolute", name, err)
		}
	}
	dir := t.TempDir()
	paths := struct{ signers, keygen, plans string }{
		filepath.Join(dir, "allowed_signers"), filepath.Join(dir, "ssh-keygen"), filepath.Join(dir, "plans"),
	}
	signers, _ := json.Marshal(paths.signers)
	keygen, _ := json.Marshal(paths.keygen)
	plans, _ := json.Marshal(paths.plans)
	c, err := Parse(configWithContext(`,"gate":{"allowedSigners":` + string(signers) + `,"sshKeygen":` + string(keygen) + `,"plansDir":` + string(plans) + `}`))
	if err != nil {
		t.Fatalf("absolute gate paths: %v", err)
	}
	if c.Gate.AllowedSigners != paths.signers || c.Gate.SSHKeygen != paths.keygen || c.Gate.PlansDir != paths.plans {
		t.Errorf("gate = %+v, want %+v", c.Gate, paths)
	}
}

// gate.minAssurance may name only a tier that needs an assurance. A typo would
// otherwise be silently ignored, leaving a write tier at its default.
func TestMinAssuranceRefusesAnUnknownTier(t *testing.T) {
	for _, tier := range []string{"reversible", "escalation", "irreversible", "privileged_read"} {
		if _, err := Parse(configWithContext(`,"gate":{"minAssurance":{"` + tier + `":"session"}}`)); err != nil {
			t.Errorf("%s: %v", tier, err)
		}
	}
	_, err := Parse(configWithContext(`,"gate":{"minAssurance":{"escalations":"session"}}`))
	e, ok := tkerr.As(err)
	if !ok || e.Code != tkerr.ConfigInvalid || !strings.Contains(e.Message, "escalations") {
		t.Errorf("err = %v, want config_invalid naming the unknown tier", err)
	}
}

// The kill switch and the default plans directory live under a fixed state path.
// XDG_STATE_HOME is the developer's shell's variable: a write gate that moved with
// it would move its own kill switch.
func TestDefaultDirsStateIgnoresXDGStateHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "xdg-state"))
	dirs, err := DefaultDirs()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, ".local", "state", "tailkeeper")
	if runtime.GOOS == "darwin" {
		want = filepath.Join(home, "Library", "Application Support", "tailkeeper", "state")
	}
	if dirs.State != want {
		t.Errorf("Dirs.State = %q, want %q", dirs.State, want)
	}
}

// A configuration written for 0.7.2 keeps loading: nothing in this slice changes
// what the read class, the ACL settings or the local tools read.
func TestA072ConfigStillLoads(t *testing.T) {
	old := `{
	  "contexts": {"prod": {"tailnetId": "T1234CNTRL", "credentials": {"read": {"provider": "exec", "command": ["/usr/bin/env", "--"]}}}},
	  "defaultContext": "prod",
	  "local": {"tailscaleBinary": "/opt/homebrew/bin/tailscale", "socket": "/var/run/tailscaled.socket", "dnsQueryAllowlist": ["example.test"]},
	  "mcp": {"profile": "core"},
	  "audit": {"reads": "metadata"},
	  "acl": {"invariantsFile": "/etc/tailkeeper/invariants.hujson", "validatePerMinute": 30},
	  "personalData": "mask",
	}`
	for _, p := range []string{"/usr/bin/env", "/opt/homebrew/bin/tailscale", "/var/run/tailscaled.socket", "/etc/tailkeeper/invariants.hujson"} {
		old = strings.ReplaceAll(old, `"`+p+`"`, jsonString(t, testAbs(p)))
	}
	c, err := Parse([]byte(old))
	if err != nil {
		t.Fatalf("a 0.7.2 configuration no longer loads: %v", err)
	}
	if c.DefaultContext != "prod" || c.Contexts["prod"].Credentials.Read.Provider != "exec" ||
		c.ACL.ValidateRate() != 30 || c.Local.TailscaleBinary != testAbs("/opt/homebrew/bin/tailscale") {
		t.Errorf("the 0.7.2 configuration read back as %+v", c)
	}
}

// On Linux the audit log lives in the same fixed per-user state directory as the
// kill switch, derived from the home directory alone: an environment variable must
// not be able to move the log away from the gate that writes it.
func TestDefaultDirsKeepsTheLinuxAuditLogWithTheState(t *testing.T) {
	home := "/home/tester"
	env := map[string]string{"XDG_STATE_HOME": "/tmp/elsewhere", "XDG_CONFIG_HOME": "/tmp/config"}
	d, err := defaultDirs("linux", home, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, ".local", "state", "tailkeeper")
	if d.State != want || d.Logs != want {
		t.Errorf("state %q, logs %q, want both %q", d.State, d.Logs, want)
	}
	if d.User != filepath.Join("/tmp/config", "tailkeeper") {
		t.Errorf("user directory = %q", d.User)
	}
}

// macOS keeps its audit log where 0.7 wrote it.
func TestDefaultDirsKeepsTheMacOSAuditLogInLogs(t *testing.T) {
	d, err := defaultDirs("darwin", "/Users/tester", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join("/Users/tester", "Library", "Logs", "tailkeeper"); d.Logs != want {
		t.Errorf("logs = %q, want %q", d.Logs, want)
	}
}

// audit.file names an existing log explicitly; a relative path would name whatever
// directory tailkeeper happens to run in.
func TestAuditFileMustBeAbsolute(t *testing.T) {
	_, err := Parse(configWithContext(`,"audit":{"file":"logs/audit.jsonl"}`))
	e, ok := tkerr.As(err)
	if !ok || e.Code != tkerr.ConfigInvalid || !strings.Contains(e.Message, "audit.file") {
		t.Errorf("err = %v, want config_invalid naming audit.file", err)
	}
}

// The configured audit.file wins; without it the log is audit.jsonl in the log
// directory. A log left at XDG_STATE_HOME's old path is read only when the
// configuration names that path.
func TestAuditPathPrefersTheConfiguredFile(t *testing.T) {
	file := testAbs("/tmp/elsewhere/audit.jsonl")
	cfg, err := Parse(configWithContext(`,"audit":{"file":` + jsonString(t, file) + `}`))
	if err != nil {
		t.Fatal(err)
	}
	l := &Loaded{Config: cfg, Dirs: Dirs{Logs: "/tmp/logs"}}
	if got, want := l.AuditPath(), file; got != want {
		t.Errorf("AuditPath = %q, want %q", got, want)
	}
	l = &Loaded{Dirs: Dirs{Logs: "/tmp/logs"}}
	if got, want := l.AuditPath(), filepath.Join("/tmp/logs", "audit.jsonl"); got != want {
		t.Errorf("AuditPath = %q, want %q", got, want)
	}
}
