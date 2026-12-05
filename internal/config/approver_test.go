package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// testPin is a well-formed key-set hash that names no real key set.
var testPin = "sha256:" + strings.Repeat("ab", 32)

// otherPin is a second well-formed key-set hash, for a block that replaces the first.
var otherPin = "sha256:" + strings.Repeat("cd", 32)

// approverConfig is a configuration with one read-only context and, when gate is not
// empty, a gate section with that JSON object as its value.
func approverConfig(gate string) string {
	body := `{"contexts":{"p":{"tailnetId":"T1234CNTRL","credentials":{"read":{"provider":"env"}}}}`
	if gate != "" {
		body += `,"gate":` + gate
	}
	return body + `}`
}

// loadUserConfig writes body as the user configuration under a temporary directory and
// loads it through Load with the real ownership check, as a process would.
func loadUserConfig(t *testing.T, body string) (*Loaded, error) {
	t.Helper()
	root := t.TempDir()
	d := Dirs{System: filepath.Join(root, "sys"), User: filepath.Join(root, "usr")}
	writeConfig(t, d.User, body)
	return Load(d, CheckOwnership)
}

// mustLoadUser is loadUserConfig for a body that must load.
func mustLoadUser(t *testing.T, body string) *Loaded {
	t.Helper()
	l, err := loadUserConfig(t, body)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return l
}

// readConfigFile returns the bytes now in the loaded configuration's file.
func readConfigFile(t *testing.T, l *Loaded) []byte {
	t.Helper()
	data, err := os.ReadFile(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// onlyTheConfigFile fails the test when the configuration's directory holds anything
// beside the configuration file: a temporary file left behind is a leak.
func onlyTheConfigFile(t *testing.T, l *Loaded) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(l.Path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 1 || names[0] != FileName {
		t.Errorf("the configuration directory holds %v, want only %s", names, FileName)
	}
}

// The block goes through a real configuration file and Load, so that the strict-key
// walker has to know the new struct: a table over Parse alone would not show it.
func TestApproverBlockLoadsAndValidates(t *testing.T) {
	good := `{"kind":"touchid","helperPath":"/Applications/Other Approver.app","teamId":"ABCDE12345","keySetHash":"` + testPin + `"}`
	cases := []struct{ name, block, want string }{
		{"good", good, ""},
		{"kind only", `{"kind":"touchid"}`, ""},
		{"no kind", `{}`, "gate.approver.kind"},
		{"bad kind", `{"kind":"ssh"}`, "gate.approver.kind"},
		{"relative path", `{"kind":"touchid","helperPath":"Approver.app"}`, "gate.approver.helperPath"},
		{"not an app", `{"kind":"touchid","helperPath":"/Applications/tailkeeper Approver"}`, "gate.approver.helperPath"},
		{"short team", `{"kind":"touchid","teamId":"ABCDE1234","keySetHash":"` + testPin + `"}`, "gate.approver.teamId"},
		{"lowercase team", `{"kind":"touchid","teamId":"abcde12345","keySetHash":"` + testPin + `"}`, "gate.approver.teamId"},
		{"short hash", `{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"sha256:abcd"}`, "gate.approver.keySetHash"},
		{"hash without its prefix", `{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"` + strings.Repeat("ab", 32) + `"}`, "gate.approver.keySetHash"},
		{"uppercase hash", `{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"sha256:` + strings.Repeat("AB", 32) + `"}`, "gate.approver.keySetHash"},
		{"team without hash", `{"kind":"touchid","teamId":"ABCDE12345"}`, "are set together"},
		{"hash without team", `{"kind":"touchid","keySetHash":"` + testPin + `"}`, "are set together"},
		{"miscased key", `{"kind":"touchid","KeySetHash":"` + testPin + `"}`, "gate.approver.KeySetHash is not a configuration key"},
		{"unknown key", `{"kind":"touchid","pin":"x"}`, "gate.approver.pin is not a configuration key"},
	}
	for _, c := range cases {
		l, err := loadUserConfig(t, approverConfig(`{"approver":`+c.block+`}`))
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: Load: %v", c.name, err)
				continue
			}
			if l.Config.Gate.Approver == nil || l.Config.Gate.Approver.Kind != KindTouchID {
				t.Errorf("%s: the block did not load: %+v", c.name, l.Config.Gate.Approver)
			}
			continue
		}
		e, ok := tkerr.As(err)
		if !ok || e.Code != tkerr.ConfigInvalid || !strings.Contains(e.Message, c.want) {
			t.Errorf("%s: err = %v, want config_invalid naming %q", c.name, err, c.want)
		}
	}
	l, err := loadUserConfig(t, approverConfig(`{"approver":`+good+`}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Approver{Kind: KindTouchID, HelperPath: "/Applications/Other Approver.app", TeamID: "ABCDE12345", KeySetHash: testPin}
	if got := l.Config.Gate.Approver; got == nil || *got != want {
		t.Errorf("the block read back as %+v, want %+v", got, want)
	}
}

func TestTouchIDIsTrueOnlyForTheTouchIDKind(t *testing.T) {
	if a, ok := (Gate{}).TouchID(); ok || a != (Approver{}) {
		t.Errorf("a gate with no approver: TouchID = %+v, %v; want no approver", a, ok)
	}
	if a, ok := (Gate{Approver: &Approver{Kind: "ssh"}}).TouchID(); ok || a != (Approver{}) {
		t.Errorf("another kind: TouchID = %+v, %v; want no approver", a, ok)
	}
	g := Gate{Approver: &Approver{Kind: KindTouchID, TeamID: "ABCDE12345", KeySetHash: testPin}}
	a, ok := g.TouchID()
	if !ok || a != *g.Approver {
		t.Fatalf("TouchID = %+v, %v; want the block", a, ok)
	}
	a.TeamID = "ZZZZZ99999"
	if g.Approver.TeamID != "ABCDE12345" {
		t.Errorf("changing the returned block changed the configuration: %+v", g.Approver)
	}
}

func TestApproverPathDefaults(t *testing.T) {
	if got := (Approver{Kind: KindTouchID}).Path(); got != DefaultHelperPath {
		t.Errorf("Path with no helperPath = %q, want %q", got, DefaultHelperPath)
	}
	if DefaultHelperPath != "/Applications/tailkeeper Approver.app" {
		t.Errorf("DefaultHelperPath = %q", DefaultHelperPath)
	}
	if got := (Approver{Kind: KindTouchID, HelperPath: "/Applications/Other.app"}).Path(); got != "/Applications/Other.app" {
		t.Errorf("Path with a helperPath = %q, want it", got)
	}
}

func TestApproverPinnedNeedsBothPins(t *testing.T) {
	for _, c := range []struct {
		a    Approver
		want bool
	}{
		{Approver{Kind: KindTouchID}, false},
		{Approver{Kind: KindTouchID, TeamID: "ABCDE12345"}, false},
		{Approver{Kind: KindTouchID, KeySetHash: testPin}, false},
		{Approver{Kind: KindTouchID, TeamID: "ABCDE12345", KeySetHash: testPin}, true},
	} {
		if got := c.a.Pinned(); got != c.want {
			t.Errorf("%+v: Pinned = %v, want %v", c.a, got, c.want)
		}
	}
}

// A pinned block is a route on a system that runs the helper; a block with no pin is not
// (R3-03), and a write provider is one either way.
func TestWriteRouteAcceptsTheApprover(t *testing.T) {
	writeProvider := `"credentials":{"read":{"provider":"env"},"write":{"provider":"oidc","clientId":"test-client-id"}}`
	read := `"credentials":{"read":{"provider":"env"}}`
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"read only", `{"contexts":{"p":{"tailnetId":"T1234CNTRL",` + read + `}}}`, false},
		{"write provider", `{"contexts":{"p":{"tailnetId":"T1234CNTRL",` + writeProvider + `}}}`, true},
		{"approver with no pin", approverConfig(`{"approver":{"kind":"touchid"}}`), false},
		{"pinned approver", approverConfig(`{"approver":{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"` + testPin + `"}}`), true},
		{"gate without approver", approverConfig(`{"minAssurance":{"escalation":"session"}}`), false},
	} {
		cfg, err := Parse([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := cfg.WriteRoute("p", true); got != c.want {
			t.Errorf("%s: WriteRoute = %v, want %v", c.name, got, c.want)
		}
	}
	forged := Config{Contexts: map[string]Context{"p": {}}, Gate: Gate{Approver: &Approver{Kind: "ssh"}}}
	if forged.WriteRoute("p", true) {
		t.Error("an approver of another kind counted as a write route")
	}
}

func TestWriteRouteNeedsTheContext(t *testing.T) {
	cfg, err := Parse([]byte(approverConfig(`{"approver":{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"` + testPin + `"}}`)))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "q", "P"} {
		if cfg.WriteRoute(name, true) {
			t.Errorf("WriteRoute(%q) = true for a context that is not configured", name)
		}
	}
	if !cfg.WriteRoute("p", true) {
		t.Error("WriteRoute(p) = false for the configured context")
	}
}

// An approver counts as a write route only once setup has pinned it (R3-03): a block with no
// pin holds no keys to check an approval against, so a plan could never be approved. The gap
// says what is missing.
func TestUnpinnedApproverIsNotAWriteRoute(t *testing.T) {
	for _, c := range []struct {
		name, block, gap string
		want             bool
	}{
		{"no pin", `{"approver":{"kind":"touchid"}}`, "run setup_writes on a Mac first", false},
		{"pinned", `{"approver":{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"` + testPin + `"}}`, "", true},
	} {
		cfg, err := Parse([]byte(approverConfig(c.block)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := cfg.WriteRoute("p", true); got != c.want {
			t.Errorf("%s: WriteRoute = %v, want %v", c.name, got, c.want)
		}
		if got := cfg.Gate.ApproverGap(true); got != c.gap {
			t.Errorf("%s: ApproverGap = %q, want %q", c.name, got, c.gap)
		}
	}
}

// A pinned approver is no write route on a system that cannot run the helper (R3-03): a
// configuration kept in a shared dotfile loads on Linux and Windows, and plans built there
// could never be approved. A write provider is still a route there, and a gate with no
// approver has no gap to name.
func TestApproverOffMacIsNotAWriteRoute(t *testing.T) {
	pinned := `{"approver":{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"` + testPin + `"}}`
	cfg, err := Parse([]byte(approverConfig(pinned)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WriteRoute("p", false) {
		t.Error("a pinned approver counted as a write route on a system that cannot run the helper")
	}
	if got, want := cfg.Gate.ApproverGap(false), "the Touch ID helper runs on macOS only"; got != want {
		t.Errorf("ApproverGap = %q, want %q", got, want)
	}
	unpinned, err := Parse([]byte(approverConfig(`{"approver":{"kind":"touchid"}}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := unpinned.Gate.ApproverGap(false), "the Touch ID helper runs on macOS only"; got != want {
		t.Errorf("ApproverGap of an unpinned block off macOS = %q, want %q: the platform comes first", got, want)
	}
	withWriter := `{"contexts":{"p":{"tailnetId":"T1234CNTRL","credentials":{"read":{"provider":"env"},"write":{"provider":"oidc","clientId":"test-client-id"}}}},"gate":` + pinned + `}`
	both, err := Parse([]byte(withWriter))
	if err != nil {
		t.Fatal(err)
	}
	if !both.WriteRoute("p", false) {
		t.Error("a write provider stopped being a write route because the approver cannot run here")
	}
	none, err := Parse([]byte(approverConfig(`{"minAssurance":{"escalation":"session"}}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := none.Gate.ApproverGap(false); got != "" {
		t.Errorf("ApproverGap with no approver = %q, want none", got)
	}
}

func TestWriteApproverAddsTheBlockAndKeepsComments(t *testing.T) {
	plans := testAbs("/var/tk/plans")
	body := "{\n  // the owner's note\n  \"contexts\": {\n" +
		"    \"p\": {\"tailnetId\": \"T1234CNTRL\", \"credentials\": {\"read\": {\"provider\": \"env\"}}}, // read only\n  },\n" +
		"  \"gate\": {\n    // where the plans live\n    \"plansDir\": " + jsonString(t, plans) + ", // kept\n  },\n}\n"
	l := mustLoadUser(t, body)
	want := Approver{Kind: KindTouchID, HelperPath: "/Applications/tailkeeper Approver.app", TeamID: "ABCDE12345", KeySetHash: testPin}
	if err := WriteApprover(l, want); err != nil {
		t.Fatal(err)
	}
	// The text is taken before Parse, which overwrites comments in the bytes it is given.
	data := readConfigFile(t, l)
	text := string(data)
	for _, comment := range []string{"// the owner's note", "// read only", "// where the plans live", "// kept"} {
		if !strings.Contains(text, comment) {
			t.Errorf("the comment %q did not survive:\n%s", comment, text)
		}
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("the file no longer loads: %v\n%s", err, text)
	}
	if got := cfg.Gate.Approver; got == nil || *got != want {
		t.Errorf("the block read back as %+v, want %+v", got, want)
	}
	if cfg.Gate.PlansDir != plans {
		t.Errorf("plansDir = %q, want %q", cfg.Gate.PlansDir, plans)
	}
	if l.Config.Gate.Approver != nil {
		t.Errorf("the running process's view changed: %+v", l.Config.Gate.Approver)
	}
	onlyTheConfigFile(t, l)
	if _, err := Load(Dirs{System: filepath.Join(t.TempDir(), "sys"), User: filepath.Dir(l.Path)}, CheckOwnership); err != nil {
		t.Errorf("Load of the written file: %v", err)
	}
}

func TestWriteApproverCreatesTheGateSection(t *testing.T) {
	for name, gate := range map[string]string{"no gate section": "", "a null gate section": "null"} {
		body := "{\n  // the owner's note\n  \"contexts\": {\n" +
			"    \"p\": {\"tailnetId\": \"T1234CNTRL\", \"credentials\": {\"read\": {\"provider\": \"env\"}}} // read only\n  }"
		if gate != "" {
			body += ",\n  \"gate\": " + gate
		}
		body += "\n}\n"
		l := mustLoadUser(t, body)
		want := Approver{Kind: KindTouchID, TeamID: "ABCDE12345", KeySetHash: testPin}
		if err := WriteApprover(l, want); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data := readConfigFile(t, l)
		text := string(data)
		for _, comment := range []string{"// the owner's note", "// read only"} {
			if !strings.Contains(text, comment) {
				t.Errorf("%s: the comment %q did not survive:\n%s", name, comment, text)
			}
		}
		cfg, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: the file no longer loads: %v\n%s", name, err, text)
		}
		if got := cfg.Gate.Approver; got == nil || *got != want {
			t.Errorf("%s: the block read back as %+v, want %+v", name, got, want)
		}
	}
}

func TestWriteApproverReplacesAnEarlierBlock(t *testing.T) {
	earlier := `{"approver":{"kind":"touchid","teamId":"ABCDE12345","keySetHash":"` + testPin + `"},"minAssurance":{"escalation":"presence"}}`
	l := mustLoadUser(t, approverConfig(earlier))
	want := Approver{Kind: KindTouchID, HelperPath: "/Applications/Other.app", TeamID: "VWXYZ67890", KeySetHash: otherPin}
	if err := WriteApprover(l, want); err != nil {
		t.Fatal(err)
	}
	data := readConfigFile(t, l)
	text := string(data)
	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("the file no longer loads: %v\n%s", err, text)
	}
	if got := cfg.Gate.Approver; got == nil || *got != want {
		t.Errorf("the block read back as %+v, want %+v", got, want)
	}
	if cfg.Gate.MinAssurance["escalation"] != AssurancePresence {
		t.Errorf("the rest of the gate section changed: %+v", cfg.Gate)
	}
	if strings.Contains(text, testPin) || strings.Count(text, `"approver"`) != 1 {
		t.Errorf("the earlier block is still in the file:\n%s", text)
	}
}

func TestWriteApproverRefusesTheSystemConfiguration(t *testing.T) {
	l := mustLoadUser(t, approverConfig(""))
	l.Source = SourceSystem
	before := readConfigFile(t, l)
	err := WriteApprover(l, Approver{Kind: KindTouchID})
	e, ok := tkerr.As(err)
	if !ok || e.Code != tkerr.ConfigUnsafe || !strings.Contains(e.Hint, "administrator") {
		t.Fatalf("err = %v, want config_unsafe with a hint to ask the administrator", err)
	}
	if string(readConfigFile(t, l)) != string(before) {
		t.Error("the system configuration was changed")
	}
	onlyTheConfigFile(t, l)
}

func TestWriteApproverKeepsTheFileMode(t *testing.T) {
	l := mustLoadUser(t, approverConfig(""))
	// 0640 is not the mode a new temporary file gets (0600), so a write that forgot the
	// original mode cannot pass by accident. The mode is compared with the one the file
	// reports before the write, because Windows reports its own bits whatever is set.
	if err := os.Chmod(l.Path, 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteApprover(l, Approver{Kind: KindTouchID}); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode() != before.Mode() {
		t.Errorf("mode after the write = %v, want %v", after.Mode(), before.Mode())
	}
	if runtime.GOOS != "windows" && after.Mode().Perm() != 0o640 {
		t.Errorf("mode after the write = %04o, want 0640", after.Mode().Perm())
	}
}

func TestWriteApproverLeavesTheFileWhenTheBlockIsInvalid(t *testing.T) {
	l := mustLoadUser(t, approverConfig(`{"minAssurance":{"escalation":"session"}}`))
	before := readConfigFile(t, l)
	err := WriteApprover(l, Approver{Kind: KindTouchID, TeamID: "ABCDE12345"})
	e, ok := tkerr.As(err)
	if !ok || e.Code != tkerr.ConfigInvalid || !strings.Contains(e.Message, "are set together") {
		t.Fatalf("err = %v, want config_invalid saying the pins are set together", err)
	}
	if string(readConfigFile(t, l)) != string(before) {
		t.Errorf("the file changed although the block was refused:\n%s", readConfigFile(t, l))
	}
	onlyTheConfigFile(t, l)
}

func TestWriteApproverRefusesASymlinkedFile(t *testing.T) {
	l := mustLoadUser(t, approverConfig(""))
	target := filepath.Join(filepath.Dir(l.Path), "target.hujson")
	if err := os.Rename(l.Path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, l.Path); err != nil {
		// Not a skip: a skip on Windows would have to be listed in docs/windows.md. A CI
		// runner that cannot make a link fails the test, so that it never passes for nothing.
		if os.Getenv("CI") != "" {
			t.Fatalf("this runner cannot make a symbolic link, so the test proves nothing: %v", err)
		}
		t.Logf("this account cannot make a symbolic link: %v", err)
		return
	}
	before, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	err = WriteApprover(l, Approver{Kind: KindTouchID})
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.ConfigUnsafe {
		t.Fatalf("err = %v, want config_unsafe", err)
	}
	after, err := os.ReadFile(target)
	if err != nil || string(after) != string(before) {
		t.Errorf("the file behind the link changed: %v\n%s", err, after)
	}
	if fi, err := os.Lstat(l.Path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v, %v", fi, err)
	}
}

// An edit made after the file was read and before the rename is not overwritten: the
// write refuses, leaves the owner's file as they saved it and leaves no temporary file.
func TestWriteApproverRefusesAFileEditedSinceItWasRead(t *testing.T) {
	l := mustLoadUser(t, approverConfig(""))
	edited := append(readConfigFile(t, l), []byte("// edited by the owner\n")...)
	beforeApproverRename = func() {
		if err := os.WriteFile(l.Path, edited, 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeApproverRename = nil })
	err := WriteApprover(l, Approver{Kind: KindTouchID})
	e, ok := tkerr.As(err)
	if !ok || e.Code != tkerr.ConfigUnsafe || !strings.Contains(e.Message, "changed while it was being checked") {
		t.Fatalf("err = %v, want config_unsafe saying the file changed", err)
	}
	if string(readConfigFile(t, l)) != string(edited) {
		t.Errorf("the owner's edit was overwritten:\n%s", readConfigFile(t, l))
	}
	onlyTheConfigFile(t, l)
}
