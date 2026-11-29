package plan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testPlan is a sealed plan with every field set, so a test can change one and see
// what the digest notices.
func testPlan(t *testing.T) Plan {
	t.Helper()
	args := json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:prod"]}`)
	p := Plan{
		Version:       Version,
		ID:            NewID("device_set_tags", args, "prod", "cli", "tailkeeper"),
		Context:       "prod",
		TailnetID:     "T1234CNTRL",
		Requester:     Requester{Kind: "cli", Client: "tailkeeper", Session: "s1", Verified: true},
		Created:       time.Date(2026, 10, 10, 9, 14, 3, 0, time.UTC),
		Expires:       time.Date(2026, 10, 11, 9, 14, 3, 0, time.UTC),
		EffectiveTier: "escalation",
		Flags:         []string{"tagging"},
		Steps: []Step{{
			Tool:         "device_set_tags",
			Effects:      []string{"access_grant", "identity_change"},
			Tier:         "escalation",
			Credential:   "write",
			Scopes:       []string{"devices:core"},
			Args:         args,
			Precondition: Precondition{Kind: "projection", Value: "sha256:aaaa"},
			PreImage:     json.RawMessage(`{"tags":[]}`),
			Undo:         "restore_pre_image",
			Summary:      "Tag nAAAA11CNTRL with tag:prod.",
			Operations:   []string{"POST /api/v2/device/nAAAA11CNTRL/tags"},
		}},
	}
	if err := Seal(&p); err != nil {
		t.Fatal(err)
	}
	return p
}

func saved(t *testing.T) (Store, Plan) {
	t.Helper()
	s := Store{
		Dir: filepath.Join(t.TempDir(), "plans"),
		Now: func() time.Time { return time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC) },
	}
	p := testPlan(t)
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	return s, p
}

func TestCanonicalSortsKeysAndKeepsNumbers(t *testing.T) {
	in := map[string]any{
		"b": json.Number("1e3"),
		"a": map[string]any{
			"z": "<&>",
			"y": []any{json.Number("100000000000000000000000"), "x"},
		},
	}
	got, err := Canonical(in)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"y":[100000000000000000000000,"x"],"z":"<&>"},"b":1e3}`
	if string(got) != want {
		t.Errorf("Canonical = %s, want %s", got, want)
	}
	if strings.Contains(string(got), `\u003c`) || strings.Contains(string(got), `\u0026`) {
		t.Errorf("Canonical escaped HTML: %s", got)
	}
}

func TestDigestCoversEveryStepField(t *testing.T) {
	base := testPlan(t)
	cases := []struct {
		name   string
		mutate func(*Plan)
	}{
		{"tool", func(p *Plan) { p.Steps[0].Tool = "device_rename" }},
		{"effects", func(p *Plan) { p.Steps[0].Effects = append(p.Steps[0].Effects, "exposure") }},
		{"tier", func(p *Plan) { p.Steps[0].Tier = "irreversible" }},
		{"credential", func(p *Plan) { p.Steps[0].Credential = "mint" }},
		{"scopes", func(p *Plan) { p.Steps[0].Scopes = append(p.Steps[0].Scopes, "auth_keys") }},
		{"args", func(p *Plan) { p.Steps[0].Args = json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:web"]}`) }},
		{"precondition kind", func(p *Plan) { p.Steps[0].Precondition.Kind = "etag" }},
		{"precondition value", func(p *Plan) { p.Steps[0].Precondition.Value = "sha256:bbbb" }},
		{"pre image", func(p *Plan) { p.Steps[0].PreImage = json.RawMessage(`{"tags":["tag:web"]}`) }},
		{"undo", func(p *Plan) { p.Steps[0].Undo = "not_possible" }},
		{"summary", func(p *Plan) { p.Steps[0].Summary = "Tag a different device." }},
		{"operations", func(p *Plan) {
			p.Steps[0].Operations = append(p.Steps[0].Operations, "GET /api/v2/device/nAAAA11CNTRL")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := testPlan(t)
			c.mutate(&p)
			if err := Seal(&p); err != nil {
				t.Fatal(err)
			}
			if p.Digest == base.Digest {
				t.Errorf("changing %s left the digest %s unchanged", c.name, p.Digest)
			}
		})
	}
}

func TestDigestIgnoresApprovalAndResults(t *testing.T) {
	p := testPlan(t)
	approved := p
	approved.Approval = &Approval{
		Approver:  "signature",
		Principal: "owner@example.com",
		Assurance: "presence",
		At:        p.Created.Add(time.Minute),
	}
	approved.Results = []Result{{Step: 0, Status: "applied", HTTPStatus: 200, Detail: "tags set"}}
	got, err := Digest(approved)
	if err != nil {
		t.Fatal(err)
	}
	if got != p.Digest {
		t.Errorf("Digest after an approval and a result = %s, want %s", got, p.Digest)
	}
}

func TestNewIDIsStableAndArgOrderFree(t *testing.T) {
	a := json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:prod","tag:web"]}`)
	b := json.RawMessage(`{ "tags": ["tag:prod", "tag:web"], "device": "nAAAA11CNTRL" }`)
	first := NewID("device_set_tags", a, "prod", "mcp", "claude-code")
	if second := NewID("device_set_tags", a, "prod", "mcp", "claude-code"); second != first {
		t.Errorf("NewID is not stable: %s then %s", first, second)
	}
	if reordered := NewID("device_set_tags", b, "prod", "mcp", "claude-code"); reordered != first {
		t.Errorf("NewID depends on argument order: %s and %s", first, reordered)
	}
	if len(first) != 12 || !idPattern.MatchString(first) {
		t.Errorf("NewID = %q, want 12 lowercase hexadecimal digits", first)
	}
	for _, other := range []string{
		NewID("device_rename", a, "prod", "mcp", "claude-code"),
		NewID("device_set_tags", a, "staging", "mcp", "claude-code"),
		NewID("device_set_tags", a, "prod", "cli", "claude-code"),
		NewID("device_set_tags", a, "prod", "mcp", "codex"),
	} {
		if other == first {
			t.Errorf("a different request got the same ID %s", first)
		}
	}
}

func TestStoreModes(t *testing.T) {
	s, p := saved(t)
	dir, err := os.Stat(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dir.Mode().Perm(); got != 0o700 {
		t.Errorf("plans directory mode = %o, want 700", got)
	}
	file, err := os.Stat(filepath.Join(s.Dir, p.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := file.Mode().Perm(); got != 0o600 {
		t.Errorf("plan file mode = %o, want 600", got)
	}
	got, err := s.Load(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest != p.Digest || got.ID != p.ID || len(got.Steps) != 1 {
		t.Errorf("Load returned %+v, want the saved plan", got)
	}
}

func TestLoadRefusesTamperedPlan(t *testing.T) {
	s, p := saved(t)
	tampered := p
	tampered.Steps = append([]Step(nil), p.Steps...)
	tampered.Steps[0].Summary = "Tag a different device with tag:prod."
	data, err := Canonical(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, p.ID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(p.ID); err == nil {
		t.Fatal("Load accepted a plan whose digest does not match its contents")
	}
}

func TestLoadRefusesBadID(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	for _, id := range []string{"../x", "", "..", "7F3A21C9E0B4", "7f3a21c9e0b", "7f3a21c9e0b4x", "../../etc/passwd"} {
		if _, err := s.Load(id); err == nil {
			t.Errorf("Load(%q) accepted a malformed ID", id)
		}
		if got := s.SignedPath(id); got != "" {
			t.Errorf("SignedPath(%q) = %q, want empty for a malformed ID", id, got)
		}
	}
	good := "7f3a21c9e0b4"
	if got, want := s.SignedPath(good), filepath.Join(s.Dir, good+".json.sig"); got != want {
		t.Errorf("SignedPath(%q) = %q, want %q", good, got, want)
	}
}

func TestMarkUsedIsSingleUse(t *testing.T) {
	s, p := saved(t)
	if err := s.MarkUsed(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUsed(p.ID); err == nil {
		t.Fatal("MarkUsed accepted the same plan twice")
	}
	if err := s.MarkUsed("../x"); err == nil {
		t.Error("MarkUsed accepted a malformed ID")
	}
}

func TestExpiredPlanRefused(t *testing.T) {
	s, p := saved(t)
	if _, err := s.Load(p.ID); err != nil {
		t.Fatalf("Load refused a live plan: %v", err)
	}
	s.Now = func() time.Time { return p.Expires.Add(time.Nanosecond) }
	if _, err := s.Load(p.ID); err == nil {
		t.Fatal("Load accepted an expired plan")
	}
}
