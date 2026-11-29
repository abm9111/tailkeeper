//go:build !windows

package plan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// testPlan is a sealed plan with every field set, so a test can change one and see
// what the digest notices.
func testPlan(t *testing.T) Plan {
	t.Helper()
	args := json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:prod"]}`)
	created := time.Date(2026, 10, 10, 9, 14, 3, 0, time.UTC)
	p := Plan{
		Version:       Version,
		ID:            NewID("device_set_tags", args, "prod", "cli", "tailkeeper", created),
		Context:       "prod",
		TailnetID:     "T1234CNTRL",
		Requester:     Requester{Kind: "cli", Client: "tailkeeper", Session: "s1", Verified: true},
		Created:       created,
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
	created := time.Date(2026, 10, 10, 9, 14, 3, 0, time.UTC)
	first := NewID("device_set_tags", a, "prod", "mcp", "claude-code", created)
	if second := NewID("device_set_tags", a, "prod", "mcp", "claude-code", created); second != first {
		t.Errorf("NewID is not stable: %s then %s", first, second)
	}
	if reordered := NewID("device_set_tags", b, "prod", "mcp", "claude-code", created); reordered != first {
		t.Errorf("NewID depends on argument order: %s and %s", first, reordered)
	}
	if len(first) != 12 || !idPattern.MatchString(first) {
		t.Errorf("NewID = %q, want 12 lowercase hexadecimal digits", first)
	}
	for _, other := range []string{
		NewID("device_rename", a, "prod", "mcp", "claude-code", created),
		NewID("device_set_tags", a, "staging", "mcp", "claude-code", created),
		NewID("device_set_tags", a, "prod", "cli", "claude-code", created),
		NewID("device_set_tags", a, "prod", "mcp", "codex", created),
	} {
		if other == first {
			t.Errorf("a different request got the same ID %s", first)
		}
	}
}

// A request repeated after its plan expired, ran or failed is a new plan: the
// creation time is part of the ID, at second precision in UTC.
func TestNewIDIncludesCreationTime(t *testing.T) {
	args := json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:prod"]}`)
	first := NewID("device_set_tags", args, "prod", "cli", "tailkeeper", time.Date(2026, 10, 10, 9, 14, 3, 0, time.UTC))
	again := NewID("device_set_tags", args, "prod", "cli", "tailkeeper", time.Date(2026, 10, 10, 9, 14, 3, 900, time.UTC))
	if again != first {
		t.Errorf("NewID differs within one second: %s and %s", first, again)
	}
	later := NewID("device_set_tags", args, "prod", "cli", "tailkeeper", time.Date(2026, 10, 10, 9, 14, 4, 0, time.UTC))
	if later == first {
		t.Errorf("a request made a second later reused the plan ID %s", first)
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

func wantPlanCode(t *testing.T, err error, code tkerr.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %s", code)
	}
	e, ok := tkerr.As(err)
	if !ok {
		t.Fatalf("error %v is not a tkerr error, want %s", err, code)
	}
	if e.Code != code {
		t.Fatalf("error code %s, want %s (%v)", e.Code, code, err)
	}
}

func TestDigestCoversEveryPlanField(t *testing.T) {
	base := testPlan(t)
	cases := []struct {
		name   string
		mutate func(*Plan)
	}{
		{"expires", func(p *Plan) { p.Expires = p.Expires.Add(time.Minute) }},
		{"tailnet", func(p *Plan) { p.TailnetID = "T9999CNTRL" }},
		{"effective tier", func(p *Plan) { p.EffectiveTier = "irreversible" }},
		{"flags", func(p *Plan) { p.Flags = append(p.Flags, "reviewed") }},
		{"requires signature", func(p *Plan) { p.RequiresSignature = true }},
		{"requester", func(p *Plan) { p.Requester.Verified = false }},
		{"context", func(p *Plan) { p.Context = "staging" }},
		{"id", func(p *Plan) { p.ID = "0123456789ac" }},
		{"version", func(p *Plan) { p.Version = Version + 1 }},
		{"created", func(p *Plan) { p.Created = p.Created.Add(time.Second) }},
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

// The owner can replace a bad signature; the replacement is atomic and the file
// stays private. A symbolic link in the signature's place is refused, so a
// replacement cannot be redirected elsewhere.
func TestSaveSignatureReplacesAtomically(t *testing.T) {
	s, p := saved(t)
	first := []byte("-----BEGIN SSH SIGNATURE-----\nfirst\n-----END SSH SIGNATURE-----\n")
	if err := s.SaveSignature(p.ID, first); err != nil {
		t.Fatal(err)
	}
	second := []byte("-----BEGIN SSH SIGNATURE-----\nsecond\n-----END SSH SIGNATURE-----\n")
	if err := s.SaveSignature(p.ID, second); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(s.SignedPath(p.ID))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(second) {
		t.Errorf("signature = %q, want the replacement %q", got, second)
	}
	fi, err := os.Stat(s.SignedPath(p.ID))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("signature mode = %o, want 600", fi.Mode().Perm())
	}
	if err := s.SaveSignature("../x", second); err == nil {
		t.Error("SaveSignature accepted a malformed ID")
	}
}

func TestSaveSignatureRefusesASymlink(t *testing.T) {
	s, p := saved(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, s.SignedPath(p.ID)); err != nil {
		t.Skipf("this file system cannot make a symbolic link: %v", err)
	}
	if err := s.SaveSignature(p.ID, []byte("signature")); err == nil {
		t.Fatal("SaveSignature replaced a symbolic link")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "untouched" {
		t.Errorf("the symlink's target changed to %q", got)
	}
}

// A plan file is never the authority for an approval or a result: both are written
// beside it, after sealing.
func TestSaveRefusesApprovalOrResultsInThePlan(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*Plan)
	}{
		{"approval", func(p *Plan) {
			p.Approval = &Approval{Approver: "signature", Principal: "owner@example.com", Assurance: "presence"}
		}},
		{"results", func(p *Plan) { p.Results = []Result{{Step: 0, Status: "applied", HTTPStatus: 200}} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := testPlan(t)
			c.mutate(&p)
			if err := Seal(&p); err != nil {
				t.Fatal(err)
			}
			s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
			wantPlanCode(t, s.Save(p), tkerr.PlanInvalid)
		})
	}
}

func TestSaveRefusesMismatchedDigest(t *testing.T) {
	p := testPlan(t)
	p.Digest = "sha256:" + strings.Repeat("0", 64)
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	wantPlanCode(t, s.Save(p), tkerr.PlanInvalid)
}

func TestPrepareDirRefusesAnOpenDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "plans")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: dir}
	wantPlanCode(t, s.Save(testPlan(t)), tkerr.ConfigUnsafe)
}

func TestLoadRefusesNonCanonicalUnknownAndTrailingBytes(t *testing.T) {
	s, p := saved(t)
	path := filepath.Join(s.Dir, p.ID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"non-canonical": bytes.Replace(data, []byte(`"version":`), []byte(`"version": `), 1),
		"unknown field": append(append([]byte{}, data[:len(data)-1]...), []byte(`,"zzz":1}`)...),
		"trailing data": append(append([]byte{}, data...), []byte(`{}`)...),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			wantPlanCode(t, func() error { _, err := s.Load(p.ID); return err }(), tkerr.PlanInvalid)
		})
	}
}

func TestLoadBindsFileNameAndVersion(t *testing.T) {
	s, p := saved(t)
	data, err := os.ReadFile(filepath.Join(s.Dir, p.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	other := "0123456789ac"
	if err := os.WriteFile(filepath.Join(s.Dir, other+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	wantPlanCode(t, func() error { _, err := s.Load(other); return err }(), tkerr.PlanInvalid)

	wrongVersion := p
	wrongVersion.Version = Version + 1
	if err := Seal(&wrongVersion); err != nil {
		t.Fatal(err)
	}
	bytes, err := Canonical(wrongVersion)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, p.ID+".json"), bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	wantPlanCode(t, func() error { _, err := s.Load(p.ID); return err }(), tkerr.PlanInvalid)
}

func TestLoadAndMarkUsedRefuseABadIDWithAFilePresent(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	bad := "ABCDEF012345"
	if err := os.WriteFile(filepath.Join(s.Dir, bad+".json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wantPlanCode(t, func() error { _, err := s.Load(bad); return err }(), tkerr.PlanInvalid)
	wantPlanCode(t, s.MarkUsed(bad), tkerr.PlanInvalid)
}

func TestMarkUsedHasOneWinnerUnderConcurrency(t *testing.T) {
	s, p := saved(t)
	const workers = 64
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- s.MarkUsed(p.ID)
		}()
	}
	wg.Wait()
	close(results)
	won, lost := 0, 0
	for err := range results {
		if err == nil {
			won++
			continue
		}
		wantPlanCode(t, err, tkerr.PlanUsed)
		lost++
	}
	if won != 1 || lost != workers-1 {
		t.Errorf("%d callers won and %d lost, want exactly one winner", won, lost)
	}
}

func TestSaveAndLoadResult(t *testing.T) {
	s, p := saved(t)
	results := []Result{
		{Step: 0, Status: "applied", HTTPStatus: 200},
		{Step: 1, Status: "outcome_unknown", HTTPStatus: 0, Detail: "the child did not report a result"},
	}
	if err := s.SaveResult(p.ID, results); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadResult(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, results) {
		t.Errorf("LoadResult = %+v, want %+v", got, results)
	}
	fi, err := os.Stat(filepath.Join(s.Dir, p.ID+".result.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("result file mode = %o, want 600", fi.Mode().Perm())
	}
	if err := s.SaveResult("../x", results); err == nil {
		t.Error("SaveResult accepted a malformed ID")
	}
	if _, err := s.LoadResult("../x"); err == nil {
		t.Error("LoadResult accepted a malformed ID")
	}
}

func TestCanonicalRefusesDuplicateKeysAndInvalidUTF8(t *testing.T) {
	for _, in := range []any{
		json.RawMessage(`{"a":1,"a":2}`),
		json.RawMessage(`{"x":{"b":1,"b":2}}`),
		json.RawMessage("\"\xff\""),
		map[string]any{"s": string([]byte{0xff})},
	} {
		_, err := Canonical(in)
		wantPlanCode(t, err, tkerr.PlanInvalid)
	}
	// The same bytes without the fault still encode: the check does not refuse
	// ordinary plans.
	if _, err := Canonical(json.RawMessage(`{"a":1,"b":2}`)); err != nil {
		t.Errorf("Canonical refused valid input: %v", err)
	}
}

// A plan file is never the authority for an approval or a result, so Load refuses
// one that carries either, exactly as Save does: a hand-edited file must not read
// as an approved plan.
func TestLoadRefusesAnApprovalOrResultInThePlanFile(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*Plan)
	}{
		{"approval", func(p *Plan) {
			p.Approval = &Approval{Approver: "signature", Principal: "owner@example.com", Assurance: "presence"}
		}},
		{"results", func(p *Plan) { p.Results = []Result{{Step: 0, Status: "applied", HTTPStatus: 200}} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := testPlan(t)
			c.mutate(&p)
			if err := Seal(&p); err != nil {
				t.Fatal(err)
			}
			data, err := Canonical(p)
			if err != nil {
				t.Fatal(err)
			}
			s := Store{Dir: filepath.Join(t.TempDir(), "plans"), Now: func() time.Time { return p.Created }}
			if err := os.MkdirAll(s.Dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.Dir, p.ID+".json"), data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = s.Load(p.ID)
			wantPlanCode(t, err, tkerr.PlanInvalid)
		})
	}
}

// The intent marker carries the audit log position of the parent's write_intent
// line, so the child can look the line up before it writes (design §14).
func TestIntentMarkerCarriesTheAuditPosition(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "plans")}
	rec := IntentRecord{Seq: 7, Hash: "sha256:" + strings.Repeat("a", 64)}
	if err := s.MarkIntent("0123456789ab", rec); err != nil {
		t.Fatal(err)
	}
	got, ok := s.Intent("0123456789ab")
	if !ok || got != rec {
		t.Fatalf("Intent = %+v, %v, want %+v", got, ok, rec)
	}
	if _, ok := s.Intent("ffffffffffff"); ok {
		t.Error("Intent found a marker that was never written")
	}
	if _, ok := s.Intent("../x"); ok {
		t.Error("Intent accepted a malformed ID")
	}
}
