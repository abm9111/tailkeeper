package approver_test

// The conformance corpus, second edition (design §6): one set of sealed plans
// and wire frames that Go and the Swift helper must accept or refuse identically,
// for the same reason, and hash identically. The plans and the accepted frames
// are built by the production path -- plan.Seal, executor.SealedBytes and
// approver.Encode -- with fixed times and IDs, so regenerating the corpus is
// byte-for-byte deterministic. Every refused file names why it is refused, in a
// vocabulary both sides map, and the bytes must show that defect. Run with
// -update to rewrite the corpus.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

var updateCorpus = flag.Bool("update", false, "regenerate the Go-Swift conformance corpus")

// corpusDir is the corpus beside this package; the Swift test finds it from
// its own #filePath, four directories up and then across to internal/approver.
var corpusDir = filepath.Join("testdata", "conformance")

const (
	corpusDevice    = "nAAAA11CNTRL"
	corpusTailnet   = "T1234CNTRL"
	corpusVersion   = 9
	minCorpusFiles  = 80
	frameWrapper    = 26 // {"body":"…","kind":"hello"} around a body of one string
	hostileCaseName = "plans/valid-hostile-controls.json"
)

var corpusCreated = time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)

// corpusReasons is the fixed vocabulary: every refused file carries one of
// these, and both sides map their own errors onto it.
var corpusReasons = map[string]bool{
	"not_canonical":    true,
	"unknown_key":      true,
	"missing_key":      true,
	"has_approval":     true,
	"digest_mismatch":  true,
	"bad_field":        true,
	"duplicate_key":    true,
	"invalid_utf8":     true,
	"too_large":        true,
	"short":            true,
	"trailing":         true,
	"unknown_kind":     true,
	"unsupported_tool": true,
	"wrong_kind":       true,
}

// setupRefusals are the fourteen refusal names that joined the closed set in
// corpus version 7 (ruling C9), in the order approver.Refusals lists them after
// presence_unavailable. Each has an accepted result body, so a build that drops
// a name from either side's closed set fails a named file.
var setupRefusals = []string{
	"bad_paste", "not_authenticated", "over_scoped", "scope_missing",
	"wrong_scope", "token_failed", "store_failed", "keys_failed",
	"test_denied", "proof_failed", "already_configured", "in_progress",
	"cancelled", "undo_incomplete",
}

// refusalBodyName is the corpus name of the accepted result body that refuses
// under name: the name in kebab case after result-valid-refused.
func refusalBodyName(name string) string {
	return "result-valid-refused-" + strings.ReplaceAll(name, "_", "-")
}

// corpusCase is one file of the corpus and what both parsers must do with it.
// reason is empty exactly when the file is accepted.
type corpusCase struct {
	accept     bool
	data       []byte
	digest     string
	projection string
	reason     string
}

// corpusManifestEntry is one row of manifest.json.
type corpusManifestEntry struct {
	File       string `json:"file"`
	Accept     bool   `json:"accept"`
	SHA256     string `json:"sha256"`
	Digest     string `json:"digest"`
	Projection string `json:"projection"`
	Reason     string `json:"reason"`
}

// corpusManifest lists every corpus file so the Swift test can read the corpus
// without a compiler for the Go package.
type corpusManifest struct {
	Version int                   `json:"version"`
	Files   []corpusManifestEntry `json:"files"`
}

// hostileControls is the summary and undo of the case the hostile-character test
// names: every character the canonical writer must carry through, in order.
const hostileControls = "\n\r\t\b\f\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\u000b\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f\u007f\u2028\u2029<&>\u202e\u200b\U0001F600"

// hostileCharacters is every character the hostile case must hold.
func hostileCharacters() []string {
	out := []string{"\n", "\r", "\t", "\b", "\f", "<", ">", "&", "\u007f", "\u2028", "\u2029", "\u202e", "\u200b", "\U0001F600"}
	for r := rune(0); r <= 0x1f; r++ {
		out = append(out, string(r))
	}
	return out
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

// corpusPlan builds and seals one device_set_tags plan through the production
// path: plan.Seal computes the digest, and executor.SealedBytes writes the
// bytes the executor saves and the helper parses.
func corpusPlan(t *testing.T, id, context, summary, undo, tier string, effects, current, desired, flags []string) plan.Plan {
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
	if flags == nil {
		flags = []string{}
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
		Flags:             flags,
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

// rawFrame returns payload behind the 4-byte big-endian length prefix.
func rawFrame(payload []byte) []byte {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame
}

// planCases builds the accepted plans.
func planCases(t *testing.T) map[string]corpusCase {
	t.Helper()
	cases := make(map[string]corpusCase)
	valid := []struct {
		name, id, context, summary, undo, tier string
		effects, current, desired, flags       []string
	}{
		{
			name: "valid-narrowing", id: "000000000001", context: "prod",
			summary: "Set tags on device " + corpusDevice + " to tag:a",
			undo:    "restore_pre_image", tier: "reversible",
			effects: []string{"access_revoke"},
			current: []string{"tag:a", "tag:b"}, desired: []string{"tag:a"},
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
		{
			name: "valid-hostile-controls", id: "000000000008", context: "prod",
			summary: "Set tags " + hostileControls,
			undo:    "restore " + hostileControls, tier: "escalation",
			effects: []string{"access_grant"},
			current: []string{"tag:a"}, desired: []string{"tag:a", "tag:b"},
		},
		{
			name: "valid-flags", id: "00000000000a", context: "prod",
			summary: "Set tags on device " + corpusDevice + " to tag:a",
			undo:    "restore_pre_image", tier: "reversible",
			effects: []string{"access_revoke"},
			current: []string{"tag:a"}, desired: []string{"tag:a"},
			flags: []string{"manual", "reviewed"},
		},
		{
			name: "valid-empty-tags", id: "00000000000b", context: "prod",
			summary: "Remove every tag from device " + corpusDevice,
			undo:    "restore_pre_image", tier: "escalation",
			effects: []string{"access_revoke"},
			current: []string{"tag:a", "tag:b"}, desired: []string{},
		},
		{
			name: "valid-tag-64", id: "00000000000c", context: "prod",
			summary: "Set tags on device " + corpusDevice + " to a tag of 64 characters",
			undo:    "restore_pre_image", tier: "escalation",
			effects: []string{"access_grant"},
			current: []string{"tag:a"}, desired: []string{"tag:" + strings.Repeat("a", plan.MaxTagName)},
		},
	}
	for _, c := range valid {
		p := corpusPlan(t, c.id, c.context, c.summary, c.undo, c.tier, c.effects, c.current, c.desired, c.flags)
		cases["plans/"+c.name+".json"] = corpusCase{
			accept:     true,
			data:       sealed(t, p),
			digest:     p.Digest,
			projection: p.Steps[0].Precondition.Value,
		}
	}
	widening := corpusWidening(t)
	cases["plans/valid-widening.json"] = corpusCase{
		accept:     true,
		data:       sealed(t, widening),
		digest:     widening.Digest,
		projection: widening.Steps[0].Precondition.Value,
	}
	// A tag of 65 characters is canonical, sealed and loadable by the plan store,
	// and refused by the stored-plan check on the Go side and by the helper's
	// parser on the Swift side, both as bad_field (ruling C10).
	tooLong := corpusPlan(t, "00000000000d", "prod",
		"Set tags on device "+corpusDevice+" to a tag of 65 characters", "restore_pre_image", "escalation",
		[]string{"access_grant"}, []string{"tag:a"}, []string{"tag:" + strings.Repeat("a", plan.MaxTagName+1)}, nil)
	cases["plans/bad-tag-65.json"] = corpusCase{accept: false, data: sealed(t, tooLong), reason: "bad_field"}
	// The helper's parser reads the pre-image, the tags the device carries, with the
	// rules it reads the tags the plan sets (plan review R2-1): a plan that removes a
	// tag of 65 characters is refused as bad_field by the stored-plan check and by the
	// parser, though every tag it sets is valid.
	longPreImage := corpusPlan(t, "00000000000e", "prod",
		"Set tags on device "+corpusDevice+" to tag:a", "restore_pre_image", "reversible",
		[]string{"access_revoke"}, []string{"tag:a", "tag:" + strings.Repeat("a", plan.MaxTagName+1)}, []string{"tag:a"}, nil)
	cases["plans/pre-image-tag-65.json"] = corpusCase{accept: false, data: sealed(t, longPreImage), reason: "bad_field"}
	return cases
}

// corpusWidening is the plan both the accepted plan file and the two signed
// message files describe: one plan, one ID and one set of sealed bytes, so the
// messages cannot quietly cover a different plan.
func corpusWidening(t *testing.T) plan.Plan {
	t.Helper()
	return corpusPlan(t, "000000000002", "prod",
		"Set tags on device "+corpusDevice+" to tag:a, tag:b", "restore_pre_image", "escalation",
		[]string{"access_grant"}, []string{"tag:a"}, []string{"tag:a", "tag:b"}, nil)
}

// tamperedPlans derives the refused plan files from one sealed widening plan.
// Each copy changes the bytes without sealing them again, and the reason names
// the one defect the bytes show: a canonical file with one member too many or
// too few, a digest that no longer covers the plan, or bytes that are not the
// canonical spelling at all.
func tamperedPlans(t *testing.T, cases map[string]corpusCase) {
	t.Helper()
	base := corpusPlan(t, "000000000009", "prod",
		"Set tags on device "+corpusDevice+" to tag:a, tag:b", "restore_pre_image", "escalation",
		[]string{"access_grant"}, []string{"tag:a"}, []string{"tag:a", "tag:b"}, nil)
	original := sealed(t, base)
	zeros := "sha256:" + strings.Repeat("0", 64)

	approval := append([]byte(`{"approval":{"approver":"touchid","assurance":"presence","at":"2026-11-29T00:00:00Z","principal":"touchid:0123456789abcdef"},`), original[1:]...)
	result := bytes.Replace(original, []byte(`,"steps":[`),
		[]byte(`,"results":[{"detail":"applied by hand","http_status":200,"status":"applied","step":0}],"steps":[`), 1)
	unknownKey := bytes.Replace(original, []byte(`,"tailnet_id":`), []byte(`,"surprise":true,"tailnet_id":`), 1)
	spaced := bytes.Replace(original, []byte(`"context":"prod"`), []byte(`"context": "prod"`), 1)
	duplicated := append([]byte(`{"context":"prod",`), original[1:]...)
	invalidUTF8 := bytes.Replace(original, []byte(`"summary":"S`), []byte("\"summary\":\"\xff"), 1)
	digestChanged := bytes.Replace(original, []byte(base.Digest), []byte(zeros), 1)
	missingKey := bytes.Replace(original, []byte(`"flags":[],`), nil, 1)
	badField := bytes.Replace(original, []byte(`"version":2`), []byte(`"version":3`), 1)

	for name, c := range map[string]corpusCase{
		"tampered-approval":      {data: approval, reason: "has_approval"},
		"tampered-results":       {data: result, reason: "has_approval"},
		"tampered-unknown-key":   {data: unknownKey, reason: "unknown_key"},
		"tampered-whitespace":    {data: spaced, reason: "not_canonical"},
		"tampered-duplicate-key": {data: duplicated, reason: "duplicate_key"},
		"tampered-invalid-utf8":  {data: invalidUTF8, reason: "invalid_utf8"},
		"tampered-digest":        {data: digestChanged, reason: "digest_mismatch"},
		"tampered-missing-key":   {data: missingKey, reason: "missing_key"},
		"tampered-bad-field":     {data: badField, reason: "bad_field"},
	} {
		if !bytes.Equal(c.data, original) {
			cases["plans/"+name+".json"] = c
		}
	}
}

// frameCases builds the wire frames: the accepted ones through approver.Encode,
// so their bytes are exactly what the codec writes, and the refused ones by
// hand, each showing the one defect its reason names.
func frameCases(t *testing.T) map[string]corpusCase {
	t.Helper()
	cases := make(map[string]corpusCase)
	accepted := []struct {
		name string
		kind approver.Kind
		body string
	}{
		{"hello", approver.KindHello, `null`},
		{"hello-empty-body", approver.KindHello, `{}`},
		{"approve", approver.KindApprove, `{"device":"nAAAA11CNTRL","n":1.0,"nested":[[null,true],{"k":"v"}],"note":"\b\f\u2028\u2029<&>\u202e\u200b\u007f😀","tags":["tag:a"]}`},
		{"result", approver.KindResult, `[1.0,-0,1e10,1E+2,123456789012345678901234567890]`},
		{"result-null", approver.KindResult, `null`},
		{"cancel", approver.KindCancel, `[]`},
		{"public-keys", approver.KindPublicKeys, `[{"class":"biometric","x963":"BAAAA11CNTRL"}]`},
		{"public-keys-empty", approver.KindPublicKeys, `[]`},
		{"audit-query", approver.KindAuditQuery, `{"since":123}`},
		{"audit-reply", approver.KindAuditReply, `[null,true,false,"x",[],{}]`},
	}
	for _, f := range accepted {
		frame, err := approver.Encode(approver.Frame{Kind: f.kind, Body: json.RawMessage(f.body)})
		if err != nil {
			t.Fatalf("encode frame %s: %v", f.name, err)
		}
		cases["frames/"+f.name+".bin"] = corpusCase{accept: true, data: frame}
	}

	big, err := approver.Encode(approver.Frame{
		Kind: approver.KindHello,
		Body: json.RawMessage(`"` + strings.Repeat("a", approver.MaxFrame-frameWrapper) + `"`),
	})
	if err != nil {
		t.Fatalf("encode the MaxFrame frame: %v", err)
	}
	if len(big) != 4+approver.MaxFrame {
		t.Fatalf("the MaxFrame frame is %d bytes, want %d", len(big), 4+approver.MaxFrame)
	}
	cases["frames/max-payload.bin"] = corpusCase{accept: true, data: big}

	hello, err := approver.Encode(approver.Frame{Kind: approver.KindHello, Body: json.RawMessage(`null`)})
	if err != nil {
		t.Fatalf("encode the hello frame: %v", err)
	}
	over := make([]byte, 4+approver.MaxFrame+1)
	binary.BigEndian.PutUint32(over[:4], uint32(approver.MaxFrame+1))
	for i := 4; i < len(over); i++ {
		over[i] = 'a'
	}
	refused := []struct {
		name   string
		data   []byte
		reason string
	}{
		{"over-limit", over, "too_large"},
		{"short", hello[:len(hello)-1], "short"},
		{"trailing", append(append([]byte{}, hello...), 'x'), "trailing"},
		{"unknown-kind", rawFrame([]byte(`{"body":{},"kind":"unknown"}`)), "unknown_kind"},
		{"missing-body", rawFrame([]byte(`{"kind":"hello"}`)), "not_canonical"},
		{"non-ascii-key", rawFrame([]byte(`{"body":{},"bödy":{},"kind":"hello"}`)), "not_canonical"},
		{"control-key", rawFrame([]byte("{\"\\u0001kind\":\"hello\",\"body\":{}}")), "not_canonical"},
		{"duplicate-kind", rawFrame([]byte(`{"body":{},"kind":"hello","kind":"result"}`)), "duplicate_key"},
		{"hello-duplicate-member", rawFrame([]byte(`{"body":{"epoch":1,"epoch":2},"kind":"hello"}`)), "duplicate_key"},
		{"hello-plus-one-epoch", rawFrame([]byte(`{"body":{"epoch":+1},"kind":"hello"}`)), "not_canonical"},
		{"case-variant", rawFrame([]byte(`{"Body":{},"kind":"hello"}`)), "not_canonical"},
		{"bom-key", rawFrame([]byte("{\"body\":{},\"\ufeffkind\":\"hello\"}")), "not_canonical"},
		{"whitespace", rawFrame([]byte(`{"body":{}, "kind":"hello"}`)), "not_canonical"},
		{"invalid-utf8", rawFrame([]byte("{\"body\":\"\xff\",\"kind\":\"hello\"}")), "invalid_utf8"},
		{"unknown-member", rawFrame([]byte(`{"body":{},"extra":1,"kind":"hello"}`)), "not_canonical"},
		{"second-value", rawFrame([]byte(`{"body":{},"kind":"hello"}{"body":{},"kind":"hello"}`)), "not_canonical"},
	}
	for _, f := range refused {
		cases["frames/"+f.name+".bin"] = corpusCase{data: f.data, reason: f.reason}
	}
	return cases
}

// keyClassPointer is a key class as the result body carries it, or null.
func keyClassPointer(class approver.KeyClass) *approver.KeyClass {
	return &class
}

// corpusPoint returns the 65-byte X9.63 point of a fixed P-256 scalar. The
// scalar is public test material; no private key is written anywhere.
func corpusPoint(t *testing.T, scalar byte) []byte {
	t.Helper()
	raw := make([]byte, 32)
	raw[31] = scalar
	private, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		t.Fatalf("derive a corpus point: %v", err)
	}
	return private.PublicKey().Bytes()
}

// addBody encodes one body file through approver.Encode: a typed body for a
// valid case, a raw body for a malformed one. The file name's first token names
// the decoder the case belongs to.
func addBody(
	t *testing.T,
	cases map[string]corpusCase,
	name string,
	kind approver.Kind,
	body any,
	accept bool,
	reason string,
) {
	t.Helper()
	raw, ok := body.(json.RawMessage)
	if !ok {
		data, err := plan.Canonical(body)
		if err != nil {
			t.Fatalf("encode the %s body: %v", name, err)
		}
		raw = data
	}
	frame, err := approver.Encode(approver.Frame{Kind: kind, Body: raw})
	if err != nil {
		t.Fatalf("encode the %s frame: %v", name, err)
	}
	cases["bodies/"+name+".bin"] = corpusCase{accept: accept, data: frame, reason: reason}
}

// bodyCases builds the typed-body corpus: one valid body for each kind, and one
// refused body for every refusal rule the Go decoders apply. The typed bodies
// are the production structs, so an accepted file is exactly what Go writes.
func bodyCases(t *testing.T) map[string]corpusCase {
	t.Helper()
	cases := make(map[string]corpusCase)

	addBody(t, cases, "hello-valid", approver.KindHello, approver.HelloBody{Epoch: 1}, true, "")
	addBody(t, cases, "hello-zero-epoch", approver.KindHello, approver.HelloBody{Epoch: 0}, false, "bad_field")
	addBody(t, cases, "hello-negative-epoch", approver.KindHello, approver.HelloBody{Epoch: -1}, false, "bad_field")
	addBody(t, cases, "hello-unknown-member", approver.KindHello,
		json.RawMessage(`{"epoch":1,"extra":true}`), false, "not_canonical")
	addBody(t, cases, "hello-case-variant", approver.KindHello,
		json.RawMessage(`{"Epoch":1}`), false, "not_canonical")
	addBody(t, cases, "hello-not-object", approver.KindHello,
		json.RawMessage(`null`), false, "not_canonical")
	addBody(t, cases, "hello-negative-zero", approver.KindHello,
		json.RawMessage(`{"epoch":-0}`), false, "not_canonical")
	addBody(t, cases, "hello-wrong-kind", approver.KindApprove,
		approver.HelloBody{Epoch: 1}, false, "wrong_kind")

	validApprove := approver.ApproveBody{
		Epoch: 1, ExplainerModelled: true, MinAssurance: "presence", Sealed: []byte("sealed"),
	}
	addBody(t, cases, "approve-valid", approver.KindApprove, validApprove, true, "")
	addBody(t, cases, "approve-zero-epoch", approver.KindApprove,
		approver.ApproveBody{Epoch: 0, MinAssurance: "session", Sealed: []byte("sealed")}, false, "bad_field")
	addBody(t, cases, "approve-unknown-assurance", approver.KindApprove,
		approver.ApproveBody{Epoch: 1, MinAssurance: "admin", Sealed: []byte("sealed")}, false, "bad_field")
	addBody(t, cases, "approve-empty-sealed", approver.KindApprove,
		approver.ApproveBody{Epoch: 1, MinAssurance: "session", Sealed: []byte{}}, false, "bad_field")
	addBody(t, cases, "approve-non-canonical-base64", approver.KindApprove,
		json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"session","sealed":"YR=="}`),
		false, "not_canonical")
	addBody(t, cases, "approve-unknown-member", approver.KindApprove,
		json.RawMessage(`{"epoch":1,"explainer_modelled":false,"extra":true,"min_assurance":"session","sealed":"c2VhbGVk"}`),
		false, "not_canonical")
	addBody(t, cases, "approve-missing-member", approver.KindApprove,
		json.RawMessage(`{"epoch":1,"min_assurance":"session","sealed":"c2VhbGVk"}`), false, "not_canonical")
	addBody(t, cases, "approve-case-variant", approver.KindApprove,
		json.RawMessage(`{"Epoch":1,"explainer_modelled":false,"min_assurance":"session","sealed":"c2VhbGVk"}`),
		false, "not_canonical")
	addBody(t, cases, "approve-unpadded-base64", approver.KindApprove,
		json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"session","sealed":"c2VhbGVkLXBsYW4tYnl0ZXM"}`),
		false, "not_canonical")
	addBody(t, cases, "approve-url-safe-base64", approver.KindApprove,
		json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"session","sealed":"-_8="}`),
		false, "not_canonical")
	addBody(t, cases, "approve-null-sealed", approver.KindApprove,
		json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"session","sealed":null}`),
		false, "bad_field")
	addBody(t, cases, "approve-wrong-kind", approver.KindHello, validApprove, false, "wrong_kind")

	validResult := approver.ResultBody{
		KeyClass: keyClassPointer(approver.Biometric),
		Outcome:  "applied", Refusal: "", Signature: []byte("sig"), Status: 200,
	}
	addBody(t, cases, "result-valid", approver.KindResult, validResult, true, "")
	addBody(t, cases, "result-valid-refused", approver.KindResult,
		approver.ResultBody{Outcome: "refused", Refusal: "busy"}, true, "")
	for _, name := range setupRefusals {
		addBody(t, cases, refusalBodyName(name), approver.KindResult,
			approver.ResultBody{Outcome: "refused", Refusal: name}, true, "")
	}
	addBody(t, cases, "result-not-run-signed", approver.KindResult,
		approver.ResultBody{KeyClass: keyClassPointer(approver.Biometric), Outcome: "not_run", Signature: []byte("sig")},
		true, "")
	addBody(t, cases, "result-unknown-outcome", approver.KindResult,
		approver.ResultBody{Outcome: "mystery"}, false, "bad_field")
	addBody(t, cases, "result-refusal-on-applied", approver.KindResult,
		approver.ResultBody{Outcome: "applied", Refusal: "busy"}, false, "bad_field")
	addBody(t, cases, "result-refused-without-refusal", approver.KindResult,
		approver.ResultBody{Outcome: "refused"}, false, "bad_field")
	addBody(t, cases, "result-unknown-refusal", approver.KindResult,
		approver.ResultBody{Outcome: "refused", Refusal: "mystery"}, false, "bad_field")
	addBody(t, cases, "result-negative-status", approver.KindResult,
		approver.ResultBody{Outcome: "applied", Status: -1}, false, "bad_field")
	addBody(t, cases, "result-status-below-http", approver.KindResult,
		approver.ResultBody{Outcome: "applied", Status: 99}, false, "bad_field")
	addBody(t, cases, "result-status-above-http", approver.KindResult,
		approver.ResultBody{Outcome: "applied", Status: 600}, false, "bad_field")
	addBody(t, cases, "result-status-at-minimum", approver.KindResult,
		approver.ResultBody{Outcome: "applied", Status: 100}, true, "")
	addBody(t, cases, "result-status-at-maximum", approver.KindResult,
		approver.ResultBody{Outcome: "applied", Status: 599}, true, "")
	addBody(t, cases, "result-negative-retry", approver.KindResult,
		approver.ResultBody{Outcome: "refused", Refusal: "rate_limited", RetryAfterSeconds: -1}, false, "bad_field")
	addBody(t, cases, "result-unknown-key-class", approver.KindResult,
		approver.ResultBody{KeyClass: keyClassPointer(approver.KeyClass("webauthn")), Outcome: "applied"},
		false, "bad_field")
	addBody(t, cases, "result-non-canonical-base64", approver.KindResult,
		json.RawMessage(`{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":"YR==","status":0}`),
		false, "not_canonical")
	addBody(t, cases, "result-unknown-member", approver.KindResult,
		json.RawMessage(`{"extra":true,"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`),
		false, "not_canonical")
	addBody(t, cases, "result-missing-member", approver.KindResult,
		json.RawMessage(`{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null}`),
		false, "not_canonical")
	addBody(t, cases, "result-case-variant", approver.KindResult,
		json.RawMessage(`{"Key_Class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`),
		false, "not_canonical")
	addBody(t, cases, "result-unpadded-base64", approver.KindResult,
		json.RawMessage(`{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":"c2lncw","status":0}`),
		false, "not_canonical")
	addBody(t, cases, "result-url-safe-base64", approver.KindResult,
		json.RawMessage(`{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":"-_8=","status":0}`),
		false, "not_canonical")
	addBody(t, cases, "result-empty-signature", approver.KindResult,
		json.RawMessage(`{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":"","status":0}`),
		true, "")
	addBody(t, cases, "result-flagged-valid", approver.KindResult,
		approver.ResultBody{KeyClass: keyClassPointer(approver.Passcode), Outcome: "applied", PasswordAsPresence: true, Signature: []byte("sig")},
		true, "")
	addBody(t, cases, "result-signature-without-key-class", approver.KindResult,
		approver.ResultBody{Outcome: "applied", Signature: []byte("sig")}, true, "")
	addBody(t, cases, "result-signature-on-denied", approver.KindResult,
		approver.ResultBody{Outcome: "denied", Signature: []byte("sig")}, false, "bad_field")
	addBody(t, cases, "result-signature-on-refused", approver.KindResult,
		approver.ResultBody{Outcome: "refused", Refusal: "busy", Signature: []byte("sig")}, false, "bad_field")
	addBody(t, cases, "result-retry-over-limit", approver.KindResult,
		approver.ResultBody{Outcome: "refused", Refusal: "rate_limited", RetryAfterSeconds: 86401},
		false, "bad_field")
	addBody(t, cases, "result-retry-at-limit", approver.KindResult,
		approver.ResultBody{Outcome: "refused", Refusal: "rate_limited", RetryAfterSeconds: 86400},
		true, "")
	addBody(t, cases, "result-wrong-kind", approver.KindApprove, validResult, false, "wrong_kind")

	first := corpusPoint(t, 1)
	second := corpusPoint(t, 2)
	validKeys := []approver.PublicKeyBody{
		{Class: approver.Biometric, X963: first},
		{Class: approver.Passcode, X963: second},
	}
	addBody(t, cases, "public-keys-valid", approver.KindPublicKeys, validKeys, true, "")
	addBody(t, cases, "public-keys-empty", approver.KindPublicKeys, []approver.PublicKeyBody{}, false, "bad_field")
	addBody(t, cases, "public-keys-unknown-class", approver.KindPublicKeys,
		[]approver.PublicKeyBody{{Class: approver.KeyClass("webauthn"), X963: first}}, false, "bad_field")
	addBody(t, cases, "public-keys-short-point", approver.KindPublicKeys,
		[]approver.PublicKeyBody{{Class: approver.Biometric, X963: first[:64]}}, false, "bad_field")
	addBody(t, cases, "public-keys-wrong-prefix", approver.KindPublicKeys,
		[]approver.PublicKeyBody{{Class: approver.Biometric, X963: append([]byte{3}, first[1:]...)}}, false, "bad_field")
	notAPoint := make([]byte, 65)
	notAPoint[0] = 4
	addBody(t, cases, "public-keys-not-a-point", approver.KindPublicKeys,
		[]approver.PublicKeyBody{{Class: approver.Biometric, X963: notAPoint}}, false, "bad_field")
	addBody(t, cases, "public-keys-duplicate-point", approver.KindPublicKeys,
		[]approver.PublicKeyBody{
			{Class: approver.Biometric, X963: first},
			{Class: approver.Passcode, X963: first},
		}, false, "bad_field")
	addBody(t, cases, "public-keys-non-canonical-base64", approver.KindPublicKeys,
		json.RawMessage(`[{"class":"biometric","x963":"YR=="}]`), false, "not_canonical")
	unknownMember, err := plan.Canonical([]map[string]any{{
		"class": "biometric", "extra": true, "x963": first,
	}})
	if err != nil {
		t.Fatalf("encode the public-keys unknown-member body: %v", err)
	}
	addBody(t, cases, "public-keys-unknown-member", approver.KindPublicKeys,
		json.RawMessage(unknownMember), false, "not_canonical")
	addBody(t, cases, "public-keys-not-array", approver.KindPublicKeys,
		json.RawMessage(`{}`), false, "not_canonical")
	addBody(t, cases, "public-keys-case-variant", approver.KindPublicKeys,
		json.RawMessage(`[{"Class":"biometric","x963":"`+base64.StdEncoding.EncodeToString(first)+`"}]`),
		false, "not_canonical")
	addBody(t, cases, "public-keys-wrong-kind", approver.KindHello, validKeys, false, "wrong_kind")

	return cases
}

// setupCases builds the setup corpus (B6): the accepted body written from the
// production struct, and one refused body for every rule the setup validator
// applies.
func setupCases(t *testing.T) map[string]corpusCase {
	t.Helper()
	cases := make(map[string]corpusCase)
	valid := approver.SetupBody{
		Epoch:     approver.SecurityEpoch,
		Tags:      []string{"tag:a", "tag:b"},
		TailnetID: corpusTailnet,
	}
	addBody(t, cases, "setup-valid", approver.KindSetup, valid, true, "")
	addBody(t, cases, "setup-unsorted-tags", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:b", "tag:a"}, TailnetID: corpusTailnet},
		false, "bad_field")
	addBody(t, cases, "setup-duplicate-tag", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:a", "tag:a"}, TailnetID: corpusTailnet},
		false, "bad_field")
	addBody(t, cases, "setup-no-tags", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{}, TailnetID: corpusTailnet}, false, "bad_field")
	addBody(t, cases, "setup-17-tags", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: setupTagList(17), TailnetID: corpusTailnet}, false, "bad_field")
	addBody(t, cases, "setup-bad-tag-char", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:A"}, TailnetID: corpusTailnet}, false, "bad_field")
	addBody(t, cases, "setup-tag-65", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:" + strings.Repeat("a", 65)}, TailnetID: corpusTailnet},
		false, "bad_field")
	addBody(t, cases, "setup-tailnet-space", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: "T1234 CNTRL"}, false, "bad_field")
	addBody(t, cases, "setup-tailnet-empty", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: ""}, false, "bad_field")
	addBody(t, cases, "setup-zero-epoch", approver.KindSetup,
		approver.SetupBody{Epoch: 0, Tags: []string{"tag:a"}, TailnetID: corpusTailnet}, false, "bad_field")
	addBody(t, cases, "setup-unknown-member", approver.KindSetup,
		json.RawMessage(`{"epoch":1,"extra":true,"tags":["tag:a"],"tailnet_id":"T1234CNTRL"}`),
		false, "not_canonical")
	addBody(t, cases, "setup-case-variant", approver.KindSetup,
		json.RawMessage(`{"Epoch":1,"tags":["tag:a"],"tailnet_id":"T1234CNTRL"}`),
		false, "not_canonical")
	addBody(t, cases, "setup-wrong-kind", approver.KindHello, valid, false, "wrong_kind")
	// Review 1 I-7: the corpus holds an accepted body at every limit and a
	// refused body for each character rule, so a parser that moves a boundary
	// fails a named case on both sides instead of surviving a plant.
	addBody(t, cases, "setup-tag-64", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:" + strings.Repeat("a", 64)}, TailnetID: corpusTailnet}, true, "")
	addBody(t, cases, "setup-16-tags", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: setupTagList(16), TailnetID: corpusTailnet}, true, "")
	addBody(t, cases, "setup-tailnet-64", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: strings.Repeat("a", 64)}, true, "")
	addBody(t, cases, "setup-tag-hyphen-digit", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:2nd-build"}, TailnetID: corpusTailnet}, true, "")
	addBody(t, cases, "setup-tailnet-65", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: strings.Repeat("a", 65)}, false, "bad_field")
	addBody(t, cases, "setup-tailnet-del", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: "T1234CNTRL\x7f"}, false, "bad_field")
	addBody(t, cases, "setup-tailnet-non-ascii", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: "T1234CNTRLé"}, false, "bad_field")
	addBody(t, cases, "setup-tag-underscore", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:ci_bot"}, TailnetID: corpusTailnet}, false, "bad_field")
	addBody(t, cases, "setup-tag-no-prefix", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"ci-bot"}, TailnetID: corpusTailnet}, false, "bad_field")
	addBody(t, cases, "setup-tag-empty-name", approver.KindSetup,
		approver.SetupBody{Epoch: 1, Tags: []string{"tag:"}, TailnetID: corpusTailnet}, false, "bad_field")
	// A duplicate member in the body is refused before any body decoder runs:
	// Go's canonical re-encode of the frame drops the duplicate and Swift's
	// strict frame reader refuses the duplicate key, so both sides map the
	// refusal to duplicate_key. The frame is written by hand: the codec's own
	// encoder refuses a body with a duplicate member, as any strict writer
	// must.
	cases["bodies/setup-duplicate-member.bin"] = corpusCase{
		accept: false,
		data:   rawFrame([]byte(`{"body":{"epoch":1,"epoch":1,"tags":["tag:a"],"tailnet_id":"T1234CNTRL"},"kind":"setup"}`)),
		reason: "duplicate_key",
	}
	// Null tags in canonical key order reach DecodeSetup and Messages.decodeSetup
	// and are refused as bad_field (0 tags, matching approve-null-sealed; agy
	// review M-2). A missing member and a negative-zero epoch remain
	// canonical-shape refusals on both sides, so their reason is not_canonical.
	addBody(t, cases, "setup-missing-member", approver.KindSetup,
		json.RawMessage(`{"epoch":1,"tailnet_id":"T1234CNTRL"}`), false, "not_canonical")
	addBody(t, cases, "setup-null-tags", approver.KindSetup,
		json.RawMessage(`{"epoch":1,"tags":null,"tailnet_id":"T1234CNTRL"}`), false, "bad_field")
	addBody(t, cases, "setup-epoch-negative-zero", approver.KindSetup,
		json.RawMessage(`{"epoch":-0,"tags":["tag:a"],"tailnet_id":"T1234CNTRL"}`), false, "not_canonical")
	return cases
}

// messageCases writes the exact signed-message bytes for the one plan the two
// messages cover, flag off and flag on. Go writes them from approver.Message;
// Swift must produce the same bytes from SignedMessage.
func messageCases(t *testing.T) map[string]corpusCase {
	t.Helper()
	p := corpusWidening(t)
	data := sealed(t, p)
	return map[string]corpusCase{
		"messages/plain.txt":   {accept: true, data: approver.Message(p.ID, data, false)},
		"messages/flagged.txt": {accept: true, data: approver.Message(p.ID, data, true)},
	}
}

// corpusCases builds every file except the manifest.
func corpusCases(t *testing.T) map[string]corpusCase {
	t.Helper()
	cases := planCases(t)
	tamperedPlans(t, cases)
	for name, c := range frameCases(t) {
		cases[name] = c
	}
	for name, c := range bodyCases(t) {
		cases[name] = c
	}
	for name, c := range setupCases(t) {
		cases[name] = c
	}
	for name, c := range messageCases(t) {
		cases[name] = c
	}
	return cases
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
			Digest: c.digest, Projection: c.projection, Reason: c.reason,
		})
	}
	data, err := plan.Canonical(corpusManifest{Version: corpusVersion, Files: entries})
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
// decoder, the canonical-bytes check, the digest check and the version check,
// and then the stored-plan tag check the executor makes before a launch. The
// clock is fixed before the plan's expiry so expiry decides nothing here.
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
	p, err := store.Load(head.ID)
	if err != nil {
		return plan.Plan{}, err
	}
	if err := executor.CheckPlanTags(p); err != nil {
		return plan.Plan{}, err
	}
	return p, nil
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
	if manifest.Version != corpusVersion {
		t.Fatalf("manifest version = %d, want %d", manifest.Version, corpusVersion)
	}
	return manifest
}

// readCorpusFile reads one manifest file.
func readCorpusFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(corpusDir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("read %s: %v (run with -update)", name, err)
	}
	return data
}

// TestConformanceCorpus checks the committed corpus against the generator and
// against Go's own parser and codec. With -update it regenerates the corpus
// instead; nothing is random, so the bytes are stable.
func TestConformanceCorpus(t *testing.T) {
	generated := generateCorpus(t)
	if *updateCorpus {
		for _, dir := range []string{"plans", "frames", "bodies", "messages"} {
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
		if got := readCorpusFile(t, path); !bytes.Equal(got, generated[path]) {
			t.Errorf("%s is stale; run go test ./internal/approver -run TestConformanceCorpus -update", path)
		}
	}
	for _, path := range unlistedCorpusFiles(t, corpusDir, generated) {
		t.Errorf("%s is not generated by this test; run with -update", path)
	}

	manifest := readManifest(t)
	if len(manifest.Files) < minCorpusFiles {
		t.Errorf("manifest lists %d files, want at least %d", len(manifest.Files), minCorpusFiles)
	}
	if len(manifest.Files) != len(generated)-1 {
		t.Errorf("manifest lists %d files, want %d", len(manifest.Files), len(generated)-1)
	}
	seen := make(map[string]bool, len(manifest.Files))
	for _, entry := range manifest.Files {
		if seen[entry.File] {
			t.Errorf("manifest lists %s twice", entry.File)
		}
		seen[entry.File] = true
		data := readCorpusFile(t, entry.File)
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			t.Errorf("%s sha256 = %s, manifest says %s", entry.File, got, entry.SHA256)
		}
		if entry.Accept != (entry.Reason == "") {
			t.Errorf("%s: accept is %v and reason is %q", entry.File, entry.Accept, entry.Reason)
		}
		if !entry.Accept && !corpusReasons[entry.Reason] {
			t.Errorf("%s is refused for %q, which is not in the vocabulary", entry.File, entry.Reason)
		}
		switch {
		case strings.HasPrefix(entry.File, "plans/"):
			if runtime.GOOS == "windows" {
				// The plan store reads private files, which Windows does not
				// support; the plan checks run on macOS and Linux.
				continue
			}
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
		case strings.HasPrefix(entry.File, "bodies/"):
			if entry.Digest != "" || entry.Projection != "" {
				t.Errorf("%s is a body but the manifest carries a digest or projection", entry.File)
			}
			if !entry.Accept {
				// TestConformanceBodies maps every refusal; this arm only
				// proves an accepted body decodes.
				continue
			}
			frame, err := approver.Decode(data)
			if err != nil {
				t.Errorf("%s is not a frame: %v", entry.File, err)
				continue
			}
			kind, ok := bodyKind(entry.File)
			if !ok {
				t.Errorf("%s names no body kind", entry.File)
				continue
			}
			if accept, reason := decodeBodyCase(kind, frame); !accept {
				t.Errorf("%s is refused by Go for %s, want an accepted body", entry.File, reason)
			}
		case strings.HasPrefix(entry.File, "messages/"):
			if !entry.Accept {
				t.Errorf("%s is a signed message and is refused", entry.File)
			}
			if entry.Digest != "" || entry.Projection != "" {
				t.Errorf("%s is a message but the manifest carries a digest or projection", entry.File)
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
		if committed := readCorpusFile(t, path); !bytes.Equal(a, committed) {
			t.Errorf("committed %s differs from a fresh generation; run -update", path)
		}
	}
}

// TestCorpusHoldsTheHostileCharacters proves the named accepted plan carries
// every character the canonical writer must survive: the escaping rules are only
// tested by bytes that need them.
func TestCorpusHoldsTheHostileCharacters(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the plan store's private files are unsupported on Windows")
	}
	p, err := loadSealedPlan(t, readCorpusFile(t, hostileCaseName))
	if err != nil {
		t.Fatalf("%s is refused by Go: %v", hostileCaseName, err)
	}
	if len(p.Steps) != 1 {
		t.Fatalf("%s has %d steps, want one", hostileCaseName, len(p.Steps))
	}
	for _, character := range hostileCharacters() {
		if !strings.Contains(p.Steps[0].Summary, character) {
			t.Errorf("the summary of %s does not hold U+%04X", hostileCaseName, []rune(character)[0])
		}
		if !strings.Contains(p.Steps[0].Undo, character) {
			t.Errorf("the undo of %s does not hold U+%04X", hostileCaseName, []rune(character)[0])
		}
	}
}

// TestCorpusHoldsTheTagEdges proves the two tag plans sit on the edge the
// ruling names: one tag of exactly 64 name characters is accepted and one of 65
// is refused. Both sides parse the files, so a regeneration that moved the edge
// would otherwise move it for both generators at once.
func TestCorpusHoldsTheTagEdges(t *testing.T) {
	for _, c := range []struct {
		file   string
		length int
	}{
		{"plans/valid-tag-64.json", 64},
		{"plans/bad-tag-65.json", 65},
	} {
		var p plan.Plan
		if err := json.Unmarshal(readCorpusFile(t, c.file), &p); err != nil {
			t.Fatalf("decode %s: %v", c.file, err)
		}
		if len(p.Steps) != 1 {
			t.Fatalf("%s has %d steps, want one", c.file, len(p.Steps))
		}
		var args struct {
			Tags []string `json:"tags"`
		}
		if err := json.Unmarshal(p.Steps[0].Args, &args); err != nil {
			t.Fatalf("decode the arguments of %s: %v", c.file, err)
		}
		if len(args.Tags) != 1 || len(args.Tags[0]) != len("tag:")+c.length {
			t.Errorf("%s sets %v, want one tag of exactly %d name characters", c.file, args.Tags, c.length)
		}
	}
}

// TestCorpusHoldsThePreImageTagEdge proves the pre-image plan is refused for the tag
// it removes and for nothing else: the tags it sets are valid, and exactly one tag of
// its pre-image is 65 name characters. A regeneration that moved the long tag into
// the arguments would leave the file refused and the pre-image unchecked.
func TestCorpusHoldsThePreImageTagEdge(t *testing.T) {
	const file = "plans/pre-image-tag-65.json"
	var p plan.Plan
	if err := json.Unmarshal(readCorpusFile(t, file), &p); err != nil {
		t.Fatalf("decode %s: %v", file, err)
	}
	if len(p.Steps) != 1 {
		t.Fatalf("%s has %d steps, want one", file, len(p.Steps))
	}
	var args struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(p.Steps[0].Args, &args); err != nil {
		t.Fatalf("decode the arguments of %s: %v", file, err)
	}
	for _, tag := range args.Tags {
		if !plan.ValidTag(tag) {
			t.Errorf("%s sets a tag that is not valid: the file must be refused for its pre-image alone", file)
		}
	}
	var preImage []string
	if err := json.Unmarshal(p.Steps[0].PreImage, &preImage); err != nil {
		t.Fatalf("decode the pre-image of %s: %v", file, err)
	}
	long := 0
	for _, tag := range preImage {
		if len(tag) == len("tag:")+plan.MaxTagName+1 {
			long++
		} else if !plan.ValidTag(tag) {
			t.Errorf("the pre-image of %s holds a tag that is not valid for another reason", file)
		}
	}
	if long != 1 {
		t.Errorf("the pre-image of %s holds %d tags of 65 name characters, want exactly one", file, long)
	}
}

// TestCorpusReasonsAreSpecific proves each refused file shows the defect its
// reason names: a file refused as unknown_key is canonical and carries a key the
// schema does not have, a duplicate_key file carries the same key twice, and so
// on. A reason that any malformed file could earn would let the two parsers
// disagree without the corpus noticing.
func TestCorpusReasonsAreSpecific(t *testing.T) {
	manifest := readManifest(t)
	refused := 0
	for _, entry := range manifest.Files {
		if entry.Accept {
			continue
		}
		refused++
		data := readCorpusFile(t, entry.File)
		if !reasonHolds(entry.File, data, entry.Reason) {
			t.Errorf("%s is refused for %s, and its bytes do not show that defect", entry.File, entry.Reason)
		}
	}
	if refused == 0 {
		t.Fatal("the corpus holds no refused file")
	}
}

// TestConformanceBodies holds the typed-body corpus to Go: every file is a
// frame, the decoder its name selects accepts exactly the files the manifest
// accepts, and every refusal carries the manifest's reason. The required names
// keep one case per body kind and per refusal rule from disappearing.
func TestConformanceBodies(t *testing.T) {
	manifest := readManifest(t)
	required := map[string]bool{
		"bodies/hello-valid.bin":                        false,
		"bodies/hello-zero-epoch.bin":                   false,
		"bodies/hello-unknown-member.bin":               false,
		"bodies/hello-negative-zero.bin":                false,
		"bodies/hello-wrong-kind.bin":                   false,
		"bodies/approve-valid.bin":                      false,
		"bodies/approve-unknown-assurance.bin":          false,
		"bodies/approve-empty-sealed.bin":               false,
		"bodies/approve-non-canonical-base64.bin":       false,
		"bodies/approve-case-variant.bin":               false,
		"bodies/approve-unpadded-base64.bin":            false,
		"bodies/approve-url-safe-base64.bin":            false,
		"bodies/approve-null-sealed.bin":                false,
		"bodies/approve-wrong-kind.bin":                 false,
		"bodies/result-valid.bin":                       false,
		"bodies/result-valid-refused.bin":               false,
		"bodies/result-unknown-outcome.bin":             false,
		"bodies/result-refusal-on-applied.bin":          false,
		"bodies/result-refused-without-refusal.bin":     false,
		"bodies/result-unknown-refusal.bin":             false,
		"bodies/result-negative-status.bin":             false,
		"bodies/result-negative-retry.bin":              false,
		"bodies/result-not-run-signed.bin":              false,
		"bodies/result-status-below-http.bin":           false,
		"bodies/result-status-above-http.bin":           false,
		"bodies/result-status-at-minimum.bin":           false,
		"bodies/result-status-at-maximum.bin":           false,
		"bodies/result-unknown-key-class.bin":           false,
		"bodies/result-non-canonical-base64.bin":        false,
		"bodies/result-case-variant.bin":                false,
		"bodies/result-unpadded-base64.bin":             false,
		"bodies/result-url-safe-base64.bin":             false,
		"bodies/result-empty-signature.bin":             false,
		"bodies/result-flagged-valid.bin":               false,
		"bodies/result-signature-without-key-class.bin": false,
		"bodies/result-signature-on-denied.bin":         false,
		"bodies/result-signature-on-refused.bin":        false,
		"bodies/result-retry-over-limit.bin":            false,
		"bodies/result-retry-at-limit.bin":              false,
		"bodies/result-wrong-kind.bin":                  false,
		"bodies/public-keys-valid.bin":                  false,
		"bodies/public-keys-empty.bin":                  false,
		"bodies/public-keys-unknown-class.bin":          false,
		"bodies/public-keys-short-point.bin":            false,
		"bodies/public-keys-wrong-prefix.bin":           false,
		"bodies/public-keys-not-a-point.bin":            false,
		"bodies/public-keys-duplicate-point.bin":        false,
		"bodies/public-keys-non-canonical-base64.bin":   false,
		"bodies/public-keys-unknown-member.bin":         false,
		"bodies/public-keys-not-array.bin":              false,
		"bodies/public-keys-case-variant.bin":           false,
		"bodies/public-keys-wrong-kind.bin":             false,
		"bodies/setup-16-tags.bin":                      false,
		"bodies/setup-17-tags.bin":                      false,
		"bodies/setup-bad-tag-char.bin":                 false,
		"bodies/setup-case-variant.bin":                 false,
		"bodies/setup-duplicate-member.bin":             false,
		"bodies/setup-duplicate-tag.bin":                false,
		"bodies/setup-epoch-negative-zero.bin":          false,
		"bodies/setup-missing-member.bin":               false,
		"bodies/setup-no-tags.bin":                      false,
		"bodies/setup-null-tags.bin":                    false,
		"bodies/setup-tag-64.bin":                       false,
		"bodies/setup-tag-65.bin":                       false,
		"bodies/setup-tag-empty-name.bin":               false,
		"bodies/setup-tag-hyphen-digit.bin":             false,
		"bodies/setup-tag-no-prefix.bin":                false,
		"bodies/setup-tag-underscore.bin":               false,
		"bodies/setup-tailnet-64.bin":                   false,
		"bodies/setup-tailnet-65.bin":                   false,
		"bodies/setup-tailnet-del.bin":                  false,
		"bodies/setup-tailnet-empty.bin":                false,
		"bodies/setup-tailnet-non-ascii.bin":            false,
		"bodies/setup-tailnet-space.bin":                false,
		"bodies/setup-unknown-member.bin":               false,
		"bodies/setup-unsorted-tags.bin":                false,
		"bodies/setup-valid.bin":                        false,
		"bodies/setup-wrong-kind.bin":                   false,
		"bodies/setup-zero-epoch.bin":                   false,
	}
	for _, name := range setupRefusals {
		required["bodies/"+refusalBodyName(name)+".bin"] = false
	}
	checked := 0
	for _, entry := range manifest.Files {
		if !strings.HasPrefix(entry.File, "bodies/") {
			continue
		}
		data := readCorpusFile(t, entry.File)
		frame, err := approver.Decode(data)
		if err != nil {
			// A body file can be refused before any body decoder runs: a
			// duplicate member in the body makes the whole frame non-canonical.
			// The frame's reason is the manifest's, exactly as for frames/.
			if got := goFrameReason(t, data, err); !entry.Accept && got == entry.Reason {
				if _, ok := required[entry.File]; ok {
					required[entry.File] = true
				}
				checked++
				continue
			}
			t.Errorf("%s is not a frame Go decodes: %v", entry.File, err)
			continue
		}
		kind, ok := bodyKind(entry.File)
		if !ok {
			t.Errorf("%s names no body kind", entry.File)
			continue
		}
		accept, reason := decodeBodyCase(kind, frame)
		if accept != entry.Accept {
			t.Errorf("%s is accepted %v by Go, manifest says %v", entry.File, accept, entry.Accept)
		}
		if !entry.Accept && reason != entry.Reason {
			t.Errorf("%s is refused by Go for %s, manifest says %s", entry.File, reason, entry.Reason)
		}
		if _, ok := required[entry.File]; ok {
			required[entry.File] = true
		}
		checked++
	}
	for file, present := range required {
		if !present {
			t.Errorf("the corpus manifest does not list %s", file)
		}
	}
	if checked < len(required) {
		t.Errorf("the corpus holds %d body files, want at least %d", checked, len(required))
	}
}

// TestConformanceMessages proves the two signed-message files are exactly the
// bytes approver.Message writes for the plan plans/valid-widening.json: flag
// off, then the same bytes with the flag line appended.
func TestConformanceMessages(t *testing.T) {
	p := corpusWidening(t)
	data := sealed(t, p)
	if got := readCorpusFile(t, "plans/valid-widening.json"); !bytes.Equal(got, data) {
		t.Fatalf("plans/valid-widening.json is not the plan the messages cover")
	}
	plain := approver.Message(p.ID, data, false)
	flagged := approver.Message(p.ID, data, true)
	for _, c := range []struct {
		file string
		want []byte
	}{
		{"messages/plain.txt", plain},
		{"messages/flagged.txt", flagged},
	} {
		if got := readCorpusFile(t, c.file); !bytes.Equal(got, c.want) {
			t.Errorf("%s is not the signed message Go writes", c.file)
		}
	}
	if !bytes.HasPrefix(flagged, plain) {
		t.Fatal("the flagged message does not begin with the plain one")
	}
	if got := string(flagged[len(plain):]); got != "\n"+approver.PasswordAsPresenceLine {
		t.Errorf("the flag adds %q, want the password-as-presence line", got)
	}
	listed := map[string]bool{}
	for _, entry := range readManifest(t).Files {
		if !strings.HasPrefix(entry.File, "messages/") {
			continue
		}
		listed[entry.File] = true
		if !entry.Accept || entry.Reason != "" {
			t.Errorf("%s is a signed message and must be accepted with no reason", entry.File)
		}
	}
	for _, file := range []string{"messages/plain.txt", "messages/flagged.txt"} {
		if !listed[file] {
			t.Errorf("the corpus manifest does not list %s", file)
		}
	}
}

// reasonHolds reports whether data shows the defect reason names.
func reasonHolds(file string, data []byte, reason string) bool {
	switch {
	case strings.HasPrefix(file, "frames/"):
		return frameReasonHolds(data, reason)
	case strings.HasPrefix(file, "bodies/"):
		return bodyReasonHolds(file, data, reason)
	case strings.HasPrefix(file, "messages/"):
		return false
	}
	return planReasonHolds(data, reason)
}

// bodyKind names the decoder a bodies/ file is for, from the first token of its
// file name, so a file cannot be read by the wrong decoder.
func bodyKind(file string) (approver.Kind, bool) {
	name := strings.TrimPrefix(file, "bodies/")
	switch {
	case strings.HasPrefix(name, "hello-"):
		return approver.KindHello, true
	case strings.HasPrefix(name, "approve-"):
		return approver.KindApprove, true
	case strings.HasPrefix(name, "result-"):
		return approver.KindResult, true
	case strings.HasPrefix(name, "public-keys-"):
		return approver.KindPublicKeys, true
	case strings.HasPrefix(name, "setup-"):
		return approver.KindSetup, true
	}
	return "", false
}

// decodeBodyCase decodes one body file with the decoder its name selects and
// reports whether it is accepted and, when not, the manifest reason its refusal
// carries.
func decodeBodyCase(kind approver.Kind, frame approver.Frame) (bool, string) {
	var err error
	switch kind {
	case approver.KindHello:
		_, err = approver.DecodeHello(frame)
	case approver.KindApprove:
		_, err = approver.DecodeApprove(frame)
	case approver.KindResult:
		_, err = approver.DecodeResult(frame)
	case approver.KindPublicKeys:
		_, err = approver.DecodePublicKeys(frame)
	case approver.KindSetup:
		_, err = approver.DecodeSetup(frame)
	default:
		return false, "unknown_kind"
	}
	if err == nil {
		return true, ""
	}
	return false, goBodyReason(err)
}

// goBodyReason maps a typed-body refusal onto the manifest's vocabulary: a
// frame read by the wrong decoder, bytes that are not the canonical encoding of
// the body they claim, and a decoded body whose value breaks a closed set or a
// range.
func goBodyReason(err error) string {
	message := tkerr.From(err).Message
	switch {
	case strings.Contains(message, "was expected"):
		return "wrong_kind"
	case strings.Contains(message, "is not valid:"),
		strings.Contains(message, "more than one JSON value"),
		strings.Contains(message, "is not its canonical encoding"):
		return "not_canonical"
	}
	return "bad_field"
}

// bodyReasonHolds reports whether a bodies/ file shows the named defect.
func bodyReasonHolds(file string, data []byte, reason string) bool {
	frame, err := approver.Decode(data)
	if err != nil {
		// A body refused before its body decoder runs shows a frame defect: a
		// duplicate member in the body makes the whole frame non-canonical.
		return frameReasonHolds(data, reason)
	}
	kind, ok := bodyKind(file)
	if !ok {
		return false
	}
	_, got := decodeBodyCase(kind, frame)
	return got == reason
}

// planReasonHolds reports whether a plan file shows the named defect.
func planReasonHolds(data []byte, reason string) bool {
	switch reason {
	case "invalid_utf8":
		return !utf8.Valid(data)
	case "duplicate_key":
		return hasDuplicateKey(data)
	case "not_canonical":
		canonical, err := canonicalSpelling(data)
		return err != nil || !bytes.Equal(canonical, data)
	case "unknown_key", "missing_key", "has_approval", "digest_mismatch", "bad_field":
		canonical, err := canonicalSpelling(data)
		if err != nil || !bytes.Equal(canonical, data) {
			return false
		}
		keys, err := rootKeys(data)
		if err != nil {
			return false
		}
		switch reason {
		case "unknown_key":
			for key := range keys {
				if !planRootKeys[key] {
					return true
				}
			}
			return false
		case "missing_key":
			for key := range requiredPlanKeys {
				if !keys[key] {
					return true
				}
			}
			return false
		case "has_approval":
			return keys["approval"] || keys["results"]
		case "digest_mismatch":
			var p plan.Plan
			if err := json.Unmarshal(data, &p); err != nil {
				return false
			}
			want, err := plan.Digest(p)
			return err == nil && p.Digest != want
		case "bad_field":
			var head struct {
				Version int `json:"version"`
			}
			if err := json.Unmarshal(data, &head); err != nil {
				return false
			}
			return head.Version != plan.Version || carriesRefusedTag(data)
		}
	}
	return false
}

// carriesRefusedTag reports whether a plan file's first step sets a tag the
// stored-plan check refuses: the defect plans/bad-tag-65.json shows.
func carriesRefusedTag(data []byte) bool {
	var p plan.Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return false
	}
	return executor.CheckPlanTags(p) != nil
}

// frameReasonHolds reports whether a frame shows the named defect.
func frameReasonHolds(data []byte, reason string) bool {
	if len(data) < 4 {
		return reason == "short"
	}
	length := binary.BigEndian.Uint32(data[:4])
	payload := data[4:]
	switch reason {
	case "too_large":
		return length > approver.MaxFrame
	case "short":
		return length <= approver.MaxFrame && uint64(len(payload)) < uint64(length)
	case "trailing":
		return uint64(len(payload)) > uint64(length)
	case "invalid_utf8":
		return !utf8.Valid(payload)
	case "duplicate_key":
		return hasDuplicateKey(payload)
	case "not_canonical":
		canonical, err := canonicalSpelling(payload)
		if err != nil || !bytes.Equal(canonical, payload) {
			return true
		}
		// A member outside the frame's schema is canonical as generic JSON but
		// not as a frame: both parsers refuse it, and it has no reason of its
		// own in the vocabulary.
		keys, err := rootKeys(payload)
		if err != nil {
			return false
		}
		// A frame is exactly {"body":…,"kind":…}: an absent member is as much a
		// defect as one outside the schema.
		if !keys["body"] || !keys["kind"] {
			return true
		}
		for key := range keys {
			if key != "body" && key != "kind" {
				return true
			}
		}
		return false
	case "unknown_kind":
		var wire struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(payload, &wire); err != nil {
			return false
		}
		return !knownFrameKind(wire.Kind)
	}
	return false
}

// knownFrameKind reports whether kind is in the protocol's closed set.
func knownFrameKind(kind string) bool {
	switch approver.Kind(kind) {
	case approver.KindHello, approver.KindApprove, approver.KindResult, approver.KindCancel,
		approver.KindPublicKeys, approver.KindSetup, approver.KindAuditQuery, approver.KindAuditReply:
		return true
	}
	return false
}

// goFrameReason maps a Decode refusal onto the manifest's vocabulary, the same
// words the Swift helper uses. The structural refusals name themselves; a
// duplicate key and invalid UTF-8 both surface as the canonical-bytes refusal,
// so the bytes decide those two.
func goFrameReason(t *testing.T, data []byte, err error) string {
	t.Helper()
	e := tkerr.From(err)
	switch {
	case strings.Contains(e.Message, "over the 64 KiB limit"):
		return "too_large"
	case strings.Contains(e.Message, "shorter than its length prefix"),
		strings.Contains(e.Message, "ends before its length says"):
		return "short"
	case strings.Contains(e.Message, "bytes after it"):
		return "trailing"
	case strings.Contains(e.Message, "is not one tailkeeper knows"):
		return "unknown_kind"
	}
	if len(data) >= 4 {
		payload := data[4:]
		if !utf8.Valid(payload) {
			return "invalid_utf8"
		}
		if hasDuplicateKey(payload) {
			return "duplicate_key"
		}
	}
	return "not_canonical"
}

// TestCorpusGoReasonsMatch holds Go's refusal to the same reason the manifest
// names for Swift: a file both sides refuse for different reasons is not a
// conformance corpus. Plans are covered by TestCorpusReasonsAreSpecific and by
// the Swift plan-reason mapping; this test owns the frames Go's codec reads.
// The three frames that made Go refuse a missing member and a hostile key must
// be in the manifest, so a corpus that lost them fails here.
func TestCorpusGoReasonsMatch(t *testing.T) {
	manifest := readManifest(t)
	required := map[string]bool{
		"frames/missing-body.bin":  false,
		"frames/non-ascii-key.bin": false,
		"frames/control-key.bin":   false,
	}
	checked := 0
	for _, entry := range manifest.Files {
		if _, ok := required[entry.File]; ok {
			required[entry.File] = true
		}
		if entry.Accept || !strings.HasPrefix(entry.File, "frames/") {
			continue
		}
		data := readCorpusFile(t, entry.File)
		_, err := approver.Decode(data)
		if err == nil {
			t.Errorf("%s is accepted by Go, want a refusal", entry.File)
			continue
		}
		checked++
		if got := goFrameReason(t, data, err); got != entry.Reason {
			t.Errorf("%s is refused by Go for %s, manifest says %s", entry.File, got, entry.Reason)
		}
	}
	for file, present := range required {
		if !present {
			t.Errorf("the corpus manifest does not list %s", file)
		}
	}
	if checked == 0 {
		t.Fatal("the corpus holds no refused frame")
	}
}

// planRootKeys is the sealed plan's root schema, approval and results included
// so that their presence reads as has_approval rather than unknown_key.
var planRootKeys = map[string]bool{
	"version": true, "id": true, "context": true, "tailnet_id": true,
	"requester": true, "created": true, "expires": true, "effective_tier": true,
	"flags": true, "requires_signature": true, "steps": true, "digest": true,
	"approval": true, "results": true,
}

// requiredPlanKeys is the root schema a sealed plan must carry.
var requiredPlanKeys = map[string]bool{
	"version": true, "id": true, "context": true, "tailnet_id": true,
	"requester": true, "created": true, "expires": true, "effective_tier": true,
	"flags": true, "requires_signature": true, "steps": true, "digest": true,
}

// canonicalSpelling re-encodes one JSON value the way plan.Canonical writes it,
// keeping number spellings, so a difference from the file is its non-canonical
// spelling (whitespace, key order or escaping).
func canonicalSpelling(data []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return plan.Canonical(value)
}

// rootKeys reads a plan file's root member names.
func rootKeys(data []byte) (map[string]bool, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, err
	}
	keys := make(map[string]bool, len(members))
	for key := range members {
		keys[key] = true
	}
	return keys, nil
}

// hasDuplicateKey reports whether one JSON value repeats an object key at any
// depth, which encoding/json silently resolves to the last value.
func hasDuplicateKey(data []byte) bool {
	duplicate, err := scanForDuplicate(json.NewDecoder(bytes.NewReader(data)))
	return err == nil && duplicate
}

func scanForDuplicate(decoder *json.Decoder) (bool, error) {
	token, err := decoder.Token()
	if err != nil {
		return false, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return false, nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return false, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return false, fmt.Errorf("an object key is not a string")
			}
			if seen[key] {
				return true, nil
			}
			seen[key] = true
			duplicate, err := scanForDuplicate(decoder)
			if err != nil || duplicate {
				return duplicate, err
			}
		}
		_, err := decoder.Token()
		return false, err
	case '[':
		for decoder.More() {
			duplicate, err := scanForDuplicate(decoder)
			if err != nil || duplicate {
				return duplicate, err
			}
		}
		_, err := decoder.Token()
		return false, err
	}
	return false, nil
}

// unlistedCorpusFiles returns the slash-separated paths of any files on disk
// under root's corpus subdirectories that generated does not contain.
func unlistedCorpusFiles(t *testing.T, root string, generated map[string][]byte) []string {
	t.Helper()
	var unlisted []string
	for _, dir := range []string{"plans", "frames", "bodies", "messages"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			path := dir + "/" + entry.Name()
			if _, ok := generated[path]; !ok {
				unlisted = append(unlisted, path)
			}
		}
	}
	return unlisted
}

// TestCorpusOrphanCheckCoversEveryDirectory holds agy review M-2: an unlisted
// file in any of the four corpus directories — plans, frames, bodies or
// messages — must be reported by the orphan scan, not only in plans and frames.
func TestCorpusOrphanCheckCoversEveryDirectory(t *testing.T) {
	root := t.TempDir()
	want := []string{
		"plans/orphan.json",
		"frames/orphan.bin",
		"bodies/orphan.bin",
		"messages/orphan.txt",
	}
	generated := map[string][]byte{
		"plans/kept.json":   []byte("{}"),
		"frames/kept.bin":   []byte{0, 0, 0, 2, '{', '}'},
		"bodies/kept.bin":   []byte{0, 0, 0, 2, '{', '}'},
		"messages/kept.txt": []byte("ok"),
	}
	for path, data := range generated {
		full := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	for _, path := range want {
		full := filepath.Join(root, filepath.FromSlash(path))
		if err := os.WriteFile(full, []byte("orphan"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	got := unlistedCorpusFiles(t, root, generated)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("unlistedCorpusFiles = %v, want %v", got, want)
	}
}

// TestSetupNullTagsIsCanonicalAndRefusedAsBadField holds agy review M-2:
// bodies/setup-null-tags.bin must be a canonical outer frame so Decode reaches
// DecodeSetup, and DecodeSetup must refuse null tags with bad_field, matching
// the manifest entry at version 6.
func TestSetupNullTagsIsCanonicalAndRefusedAsBadField(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(corpusDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		t.Fatalf("decode manifest version: %v", err)
	}
	if head.Version < 6 {
		t.Errorf("manifest version = %d, want at least 6", head.Version)
	}
	raw := readCorpusFile(t, "bodies/setup-null-tags.bin")
	frame, err := approver.Decode(raw)
	if err != nil {
		t.Fatalf("Decode(setup-null-tags.bin) failed before DecodeSetup ran: %v", err)
	}
	if _, err := approver.DecodeSetup(frame); err == nil {
		t.Fatal("DecodeSetup(setup-null-tags.bin) succeeded, want bad_field refusal")
	} else if got := goBodyReason(err); got != "bad_field" {
		t.Errorf("DecodeSetup(setup-null-tags.bin) reason = %q, want \"bad_field\"", got)
	}
}
