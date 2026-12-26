package registry

import (
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/platform"
)

// setupMeta is a complete setup tool: a read tool that changes this machine's
// configuration and not the tailnet, listed by core and full only, and only where the
// Touch ID helper can run.
func setupMeta(name string) Meta {
	m := readMeta(name, "setup", "writes")
	m.CoreOnly, m.Setup = true, true
	m.Operations = []string{"GET /tailnet/{tailnet}/acl"}
	return m
}

// A setup tool is a read tool of the core and full profiles. One that is another tier, or
// that the reads profile could list, is refused when it is registered, so a setup tool can
// neither take the write credential nor spend the reads profile's byte budget.
func TestRegistryRefusesASetupToolThatIsNotAReadTool(t *testing.T) {
	if err := New().Add(echoTool(setupMeta("setup_writes"))); err != nil {
		t.Fatalf("a complete setup tool was refused: %v", err)
	}
	for name, change := range map[string]func(*Meta){
		"a local tool": func(m *Meta) {
			m.Tier, m.Credential, m.Scopes, m.Operations = TierLocal, CredNone, nil, nil
		},
		"a write tool": func(m *Meta) {
			m.Tier, m.Credential, m.Plans, m.Operations = TierReversible, CredWrite, true, []string{"POST /device/{id}/tags"}
		},
		"a tool the reads profile could list": func(m *Meta) { m.CoreOnly = false },
	} {
		m := setupMeta("setup_writes")
		change(&m)
		if err := New().Add(echoTool(m)); err == nil || !strings.Contains(err.Error(), "setup tool") {
			t.Errorf("%s: err = %v, want a refusal that names the setup tool", name, err)
		}
	}
}

// listsSetup reports whether the profile lists the setup tool.
func listsSetup(t *testing.T, r *Registry, profile string, writeEnabled bool) bool {
	t.Helper()
	list, err := r.ProfileWith(profile, false, writeEnabled)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list {
		if tool.Meta.Name == "setup_writes" {
			return true
		}
	}
	return false
}

// The setup tool is advertised by core and full on a Mac and by nothing anywhere else, with or
// without a write route: setup is what makes the first one.
func TestSetupToolIsAdvertisedOnlyOnMacInCoreAndFull(t *testing.T) {
	r := New()
	if err := r.Add(echoTool(setupMeta("setup_writes"))); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		profile string
		want    bool
	}{{"core", platform.TouchID}, {"full", platform.TouchID}} {
		for _, writeEnabled := range []bool{false, true} {
			if got := listsSetup(t, r, c.profile, writeEnabled); got != c.want {
				t.Errorf("profile %s, write route %v lists the setup tool: %v, want %v", c.profile, writeEnabled, got, c.want)
			}
		}
	}
}

// The reads profile never lists it, on any system, so its byte budget does not grow.
func TestSetupToolIsNotInTheReadsProfile(t *testing.T) {
	r := New()
	if err := r.Add(echoTool(setupMeta("setup_writes"))); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"", "reads"} {
		for _, writeEnabled := range []bool{false, true} {
			if listsSetup(t, r, profile, writeEnabled) {
				t.Errorf("profile %q, write route %v lists the setup tool", profile, writeEnabled)
			}
		}
	}
}
