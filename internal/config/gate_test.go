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
		"exec": {`{"provider":"exec","command":["/usr/bin/env","--"]}`, "exec"},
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
	const old = `{
	  "contexts": {"prod": {"tailnetId": "T1234CNTRL", "credentials": {"read": {"provider": "exec", "command": ["/usr/bin/env", "--"]}}}},
	  "defaultContext": "prod",
	  "local": {"tailscaleBinary": "/opt/homebrew/bin/tailscale", "socket": "/var/run/tailscaled.socket", "dnsQueryAllowlist": ["example.test"]},
	  "mcp": {"profile": "core"},
	  "audit": {"reads": "metadata"},
	  "acl": {"invariantsFile": "/etc/tailkeeper/invariants.hujson", "validatePerMinute": 30},
	  "personalData": "mask",
	}`
	c, err := Parse([]byte(old))
	if err != nil {
		t.Fatalf("a 0.7.2 configuration no longer loads: %v", err)
	}
	if c.DefaultContext != "prod" || c.Contexts["prod"].Credentials.Read.Provider != "exec" ||
		c.ACL.ValidateRate() != 30 || c.Local.TailscaleBinary != "/opt/homebrew/bin/tailscale" {
		t.Errorf("the 0.7.2 configuration read back as %+v", c)
	}
}
