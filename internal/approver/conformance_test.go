package approver_test

// The conformance corpus (design §6): one set of sealed plans and wire frames
// that Go and the Swift helper must accept or refuse identically and hash
// identically. The plans are built by the production path -- plan.Seal and
// executor.SealedBytes -- with fixed times and IDs, so regenerating the corpus
// is byte-for-byte deterministic. Run with -update to rewrite it.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
)

var updateCorpus = flag.Bool("update", false, "regenerate the Go-Swift conformance corpus")

// corpusDir is the corpus beside this package; the Swift test finds it from
// its own #filePath, four directories up and then across to internal/approver.
var corpusDir = filepath.Join("testdata", "conformance")

const (
	corpusDevice  = "nAAAA11CNTRL"
	corpusTailnet = "T1234CNTRL"
)

var corpusCreated = time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)

// corpusCase is one file of the corpus and what both parsers must do with it.
type corpusCase struct {
	accept     bool
	data       []byte
	digest     string
	projection string
}

// corpusManifestEntry is one row of manifest.json.
type corpusManifestEntry struct {
	File       string `json:"file"`
	Accept     bool   `json:"accept"`
	SHA256     string `json:"sha256"`
	Digest     string `json:"digest"`
	Projection string `json:"projection"`
}

// corpusManifest lists every corpus file so the Swift test can read the corpus
// without a compiler for the Go package.
type corpusManifest struct {
	Version int                   `json:"version"`
	Files   []corpusManifestEntry `json:"files"`
}

// corpusPlan builds and seals one device_set_tags plan through the production
// path: plan.Seal computes the digest, and executor.SealedBytes writes the
// bytes the executor saves and the helper parses.
func corpusPlan(t *testing.T, id, context, summary, undo, tier string, effects, current, desired []string) plan.Plan {
	t.Helper()
	args, err := plan.Canonical(struct {
		Device string   `json:"device"`
		Tags   []string `json:"tags"`
	}{Device: corpusDevice, Tags: desired})
	if err != nil {
		t.Fatalf("encode args: %v", err)
	}
	preImage, err := plan.Canonical(current)
	if err != nil {
		t.Fatalf("encode pre-image: %v", err)
	}
	p := plan.Plan{
		Version:           plan.Version,
		ID:                id,
		Context:           context,
		TailnetID:         corpusTailnet,
		Requester:         plan.Requester{Kind: "cli", Client: "tailkeeper", Session: "session-1"},
		Created:           corpusCreated,
		Expires:           corpusCreated.Add(24 * time.Hour),
		EffectiveTier:     tier,
		Flags:             []string{},
		RequiresSignature: false,
		Steps: []plan.Step{{
			Tool:         "device_set_tags",
			Effects:      effects,
			Tier:         tier,
			Credential:   "write",
			Scopes:       []string{"devices:core"},
			Args:         args,
			Precondition: plan.Precondition{Kind: "projection", Value: corpusProjection(t, current)},
			PreImage:     preImage,
			Undo:         undo,
			Summary:      summary,
			Operations:   []string{"POST /api/v2/device/" + corpusDevice + "/tags"},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		t.Fatalf("seal %s: %v", id, err)
	}
	return p
}

// corpusProjection is the precondition's hash: SHA-256 of the canonical sorted
// tag list, exactly as internal/tools computes it.
func corpusProjection(t *testing.T, tags []string) string {
	t.Helper()
	canonical, err := plan.Canonical(tags)
	if err != nil {
		t.Fatalf("encode tags: %v", err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// sealed returns the plan's bytes as they are saved: canonical, with the
// digest and without an approval or results.
func sealed(t *testing.T, p plan.Plan) []byte {
	t.Helper()
	data, err := executor.SealedBytes(p)
	if err != nil {
		t.Fatalf("sealed bytes for plan %s: %v", p.ID, err)
	}
	return data
}

// hostileTags is the largest tag set a plan may carry, named without a device
// name: the corpus must exercise sorting and the size limit, not a device.
func hostileTags() []string {
	tags := make([]string, 0, 32)
	for i := 0; i < 32; i++ {
		tags = append(tags, fmt.Sprintf("tag:t%02d", i))
	}
	return tags
}

// corpusCases builds every file except the manifest.
func corpusCases(t *testing.T) map[string]corpusCase {
	t.Helper()
	cases := make(map[string]corpusCase)

	valid := []struct {
		name, id, context, summary, undo, tier string
		effects, current, desired              []string
	}{
		{
			name: "valid-narrowing", id: "000000000001", context: "prod",
			summary: "Set tags on device " + corpusDevice + " to tag:a",
			undo:    "restore_pre_image", tier: "reversible",
			effects: []string{"access_revoke"},
			current: []string{"tag:a", "tag:b"}, desired: []string{"tag:a"},
		},
		{
			name: "valid-widening", id: "000000000002", context: "prod",
			summary: "Set tags on device " + corpusDevice + " to tag:a, tag:b",
			undo:    "restore_pre_image", tier: "escalation",
			effects: []string{"access_grant"},
			current: []string{"tag:a"}, desired: []string{"tag:a", "tag:b"},
		},
		{
			name: "valid-user-owned", id: "000000000003", context: "prod",
			summary: "Set tags on device " + corpusDevice + " to tag:a",
			undo:    "not_possible", tier: "irreversible",
			effects: []string{"identity_change", "access_grant"},
			current: []string{}, desired: []string{"tag:a"},
		},
		{
			name: "valid-hostile-tags", id: "000000000004", context: "prod",
			summary: "Set tags \b\f\u2028\u2029<&>\u202e\u200b\u007f\U0001F600\"\\",
			undo:    "restore_pre_image", tier: "escalation",
			effects: []string{"access_grant"},
			current: []string{}, desired: hostileTags(),
		},
		{
			name: "valid-unicode", id: "000000000005", context: "pröd-東京",
			summary: "Résumé des étiquettes",
			undo:    "restore_préimage_😀", tier: "reversible",
			effects: []string{"access_revoke"},
			current: []string{"tag:a"}, desired: []string{"tag:a"},
		},
		{
			name: "valid-u2028-summary", id: "000000000006", context: "prod",
			summary: "Set tags\u2028now",
			undo:    "restore_pre_image", tier: "reversible",
			effects: []string{"access_revoke"},
			current: []string{"tag:a"}, desired: []string{"tag:a"},
		},
		{
			name: "valid-html-summary", id: "000000000007", context: "prod",
			summary: "Set tags <&> now",
			undo:    "restore_pre_image", tier: "reversible",
			effects: []string{"access_revoke"},
			current: []string{"tag:a"}, desired: []string{"tag:a"},
		},
	}
	for _, c := range valid {
		p := corpusPlan(t, c.id, c.context, c.summary, c.undo, c.tier, c.effects, c.current, c.desired)
		cases["plans/"+c.name+".json"] = corpusCase{
			accept:     true,
			data:       sealed(t, p),
			digest:     p.Digest,
			projection: p.Steps[0].Precondition.Value,
		}
	}

	base := corpusPlan(t, "000000000008", "prod",
		"Set tags on device "+corpusDevice+" to tag:a, tag:b", "restore_pre_image", "escalation",
		[]string{"access_grant"}, []string{"tag:a"}, []string{"tag:a", "tag:b"})
	for name, data := range tampered(t, base) {
		cases["plans/"+name+".json"] = corpusCase{data: data}
	}

	frames := map[string][]byte{}
	var hello []byte
	for _, kind := range []approver.Kind{
		approver.KindHello,
		approver.KindApprove,
		approver.KindResult,
		approver.KindCancel,
		approver.KindPublicKeys,
		approver.KindAuditQuery,
		approver.KindAuditReply,
	} {
		frame, err := approver.Encode(approver.Frame{Kind: kind, Body: json.RawMessage(`{"seq":1}`)})
		if err != nil {
			t.Fatalf("encode frame %s: %v", kind, err)
		}
		if kind == approver.KindHello {
			hello = frame
		}
		frames["frames/"+string(kind)+".json"] = frame
	}
	over := make([]byte, 4)
	binary.BigEndian.PutUint32(over, uint32(approver.MaxFrame+1))
	frames["frames/oversize.json"] = over
	frames["frames/short.json"] = hello[:len(hello)-1]
	frames["frames/trailing.json"] = append(append([]byte{}, hello...), 'x')
	payload := []byte(`{"body":{},"kind":"unknown"}`)
	unknown := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(unknown, uint32(len(payload)))
	copy(unknown[4:], payload)
	frames["frames/unknown-kind.json"] = unknown
	for name, data := range frames {
		accept := strings.HasPrefix(name, "frames/hello.json") ||
			strings.HasPrefix(name, "frames/approve.json") ||
			strings.HasPrefix(name, "frames/result.json") ||
			strings.HasPrefix(name, "frames/cancel.json") ||
			strings.HasPrefix(name, "frames/public_keys.json") ||
			strings.HasPrefix(name, "frames/audit_query.json") ||
			strings.HasPrefix(name, "frames/audit_reply.json")
		cases[name] = corpusCase{accept: accept, data: data}
	}
	return cases
}

// tampered derives the refused plan files from one sealed widening plan. Each
// copy changes the bytes without sealing them again, except that a second step
// is inserted and the stale digest no longer covers the plan.
func tampered(t *testing.T, base plan.Plan) map[string][]byte {
	t.Helper()
	original := sealed(t, base)
	zeros := "sha256:" + strings.Repeat("0", 64)

	oneByte := bytes.Replace(original, []byte(`"prod"`), []byte(`"proe"`), 1)
	digestChanged := bytes.Replace(original, []byte(base.Digest), []byte(zeros), 1)

	reordered := bytes.Replace(original,
		[]byte(`"context":"prod","created":"2026-11-29T00:00:00Z"`),
		[]byte(`"created":"2026-11-29T00:00:00Z","context":"prod"`), 1)
	spaced := make([]byte, 0, len(original)+1)
	spaced = append(spaced, original[:2]...)
	spaced = append(spaced, ' ')
	spaced = append(spaced, original[2:]...)

	duplicatedKey := append([]byte(`{"context":"prod",`), original[1:]...)
	unknownKey := append([]byte(`{"surprise":true,`), original[1:]...)
	approval := append([]byte(`{"approval":{"approver":"touchid","principal":"touchid:0123456789abcdef","assurance":"presence","at":"2026-11-29T00:00:00Z"},`), original[1:]...)

	stepsStart := bytes.Index(original, []byte(`"steps":[`))
	stepsEnd := bytes.Index(original[stepsStart:], []byte(`],"tailnet_id":`))
	if stepsStart < 0 || stepsEnd < 0 {
		t.Fatal("the base plan has no steps member to duplicate")
	}
	stepsEnd += stepsStart
	elem := original[stepsStart+len(`"steps":[`) : stepsEnd]
	secondStep := make([]byte, 0, len(original)+len(elem)+1)
	secondStep = append(secondStep, original[:stepsEnd]...)
	secondStep = append(secondStep, ',')
	secondStep = append(secondStep, elem...)
	secondStep = append(secondStep, original[stepsEnd:]...)

	return map[string][]byte{
		"tampered-one-byte":      oneByte,
		"tampered-digest":        digestChanged,
		"tampered-key-reordered": reordered,
		"tampered-space":         spaced,
		"tampered-duplicate-key": duplicatedKey,
		"tampered-unknown-key":   unknownKey,
		"tampered-approval":      approval,
		"tampered-second-step":   secondStep,
	}
}

// corpusManifestBytes renders manifest.json from the cases, sorted by path, so
// two generations are byte-equal.
func corpusManifestBytes(t *testing.T, cases map[string]corpusCase) []byte {
	t.Helper()
	paths := make([]string, 0, len(cases))
	for path := range cases {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	entries := make([]corpusManifestEntry, 0, len(paths))
	for _, path := range paths {
		c := cases[path]
		sum := sha256.Sum256(c.data)
		entries = append(entries, corpusManifestEntry{
			File: path, Accept: c.accept, SHA256: hex.EncodeToString(sum[:]),
			Digest: c.digest, Projection: c.projection,
		})
	}
	data, err := plan.Canonical(corpusManifest{Version: 1, Files: entries})
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	return append(data, '\n')
}

// generateCorpus returns every corpus file, manifest included, keyed by its
// slash-separated path under testdata/conformance.
func generateCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	cases := corpusCases(t)
	files := make(map[string][]byte, len(cases)+1)
	for path, c := range cases {
		files[path] = c.data
	}
	files["manifest.json"] = corpusManifestBytes(t, cases)
	return files
}

// sortedCorpusPaths returns the corpus keys in byte order, so a failure names the
// same file on every run.
func sortedCorpusPaths(files map[string][]byte) []string {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// validPlanID mirrors plan's own rule so a tampered file cannot name a path
// outside the temporary directory.
func validPlanID(id string) bool {
	if len(id) != 12 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// loadSealedPlan runs a plan file through the production store: the strict
// decoder, the canonical-bytes check, the digest check and the version check.
// The clock is fixed before the plan's expiry so expiry decides nothing here.
func loadSealedPlan(t *testing.T, data []byte) (plan.Plan, error) {
	t.Helper()
	var head struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return plan.Plan{}, err
	}
	if !validPlanID(head.ID) {
		return plan.Plan{}, fmt.Errorf("the plan file names no valid plan ID")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, head.ID+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write plan copy: %v", err)
	}
	store := plan.Store{Dir: dir, Now: func() time.Time { return corpusCreated.Add(time.Minute) }}
	return store.Load(head.ID)
}

// readManifest reads the committed manifest from disk.
func readManifest(t *testing.T) corpusManifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(corpusDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest corpusManifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.Version != 1 {
		t.Fatalf("manifest version = %d, want 1", manifest.Version)
	}
	return manifest
}

// TestConformanceCorpus checks the committed corpus against the generator and
// against Go's own parser and codec. With -update it regenerates the corpus
// instead; nothing is random, so the bytes are stable.
func TestConformanceCorpus(t *testing.T) {
	generated := generateCorpus(t)
	if *updateCorpus {
		for _, dir := range []string{"plans", "frames"} {
			if err := os.RemoveAll(filepath.Join(corpusDir, dir)); err != nil {
				t.Fatalf("clear %s: %v", dir, err)
			}
		}
		for path, data := range generated {
			full := filepath.Join(corpusDir, filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatalf("make directory for %s: %v", path, err)
			}
			if err := os.WriteFile(full, data, 0o600); err != nil {
				t.Fatalf("write %s: %v", path, err)
			}
		}
		t.Logf("regenerated %d corpus files", len(generated))
		return
	}

	// The committed bytes are what this build generates.
	for _, path := range sortedCorpusPaths(generated) {
		want := generated[path]
		got, err := os.ReadFile(filepath.Join(corpusDir, filepath.FromSlash(path)))
		if err != nil {
			t.Fatalf("read %s: %v (run with -update)", path, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale; run go test ./internal/approver -run TestConformanceCorpus -update", path)
		}
	}
	for _, dir := range []string{"plans", "frames"} {
		entries, err := os.ReadDir(filepath.Join(corpusDir, dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			path := dir + "/" + entry.Name()
			if _, ok := generated[path]; !ok {
				t.Errorf("%s is not generated by this test; run with -update", path)
			}
		}
	}

	manifest := readManifest(t)
	if len(manifest.Files) != len(generated)-1 {
		t.Errorf("manifest lists %d files, want %d", len(manifest.Files), len(generated)-1)
	}
	seen := make(map[string]bool, len(manifest.Files))
	for _, entry := range manifest.Files {
		if seen[entry.File] {
			t.Errorf("manifest lists %s twice", entry.File)
		}
		seen[entry.File] = true
		data, err := os.ReadFile(filepath.Join(corpusDir, filepath.FromSlash(entry.File)))
		if err != nil {
			t.Errorf("read %s: %v", entry.File, err)
			continue
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			t.Errorf("%s sha256 = %s, manifest says %s", entry.File, got, entry.SHA256)
		}
		switch {
		case strings.HasPrefix(entry.File, "plans/"):
			p, err := loadSealedPlan(t, data)
			if entry.Accept {
				if err != nil {
					t.Errorf("%s is refused by Go: %v", entry.File, err)
					continue
				}
				if p.Digest != entry.Digest {
					t.Errorf("%s digest = %s, manifest says %s", entry.File, p.Digest, entry.Digest)
				}
				if len(p.Steps) != 1 || p.Steps[0].Precondition.Value != entry.Projection {
					t.Errorf("%s projection does not match the manifest", entry.File)
				}
			} else {
				if err == nil {
					t.Errorf("%s is accepted by Go, want a refusal", entry.File)
				}
				if entry.Digest != "" || entry.Projection != "" {
					t.Errorf("%s is refused but the manifest carries a digest or projection", entry.File)
				}
			}
		case strings.HasPrefix(entry.File, "frames/"):
			_, err := approver.Decode(data)
			if entry.Accept && err != nil {
				t.Errorf("%s is refused by Go: %v", entry.File, err)
			}
			if !entry.Accept && err == nil {
				t.Errorf("%s is accepted by Go, want a refusal", entry.File)
			}
			if entry.Digest != "" || entry.Projection != "" {
				t.Errorf("%s is a frame but the manifest carries a digest or projection", entry.File)
			}
		default:
			t.Errorf("%s is in no corpus directory", entry.File)
		}
	}
}

// TestCorpusIsDeterministic proves two generations are byte-equal and that the
// committed corpus is exactly what this build generates, so a clean checkout
// reproduces the bytes a developer regenerated.
func TestCorpusIsDeterministic(t *testing.T) {
	first := generateCorpus(t)
	second := generateCorpus(t)
	if len(first) != len(second) {
		t.Fatalf("first generation has %d files, second has %d", len(first), len(second))
	}
	for _, path := range sortedCorpusPaths(first) {
		a := first[path]
		b, ok := second[path]
		if !ok {
			t.Errorf("%s is missing from the second generation", path)
			continue
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs between two generations", path)
		}
		committed, err := os.ReadFile(filepath.Join(corpusDir, filepath.FromSlash(path)))
		if err != nil {
			t.Errorf("read committed %s: %v (run with -update)", path, err)
			continue
		}
		if !bytes.Equal(a, committed) {
			t.Errorf("committed %s differs from a fresh generation; run with -update", path)
		}
	}
}
