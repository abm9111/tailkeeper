package approver_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// canonicalRaw returns v's canonical JSON as a frame body.
func canonicalRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	body, err := plan.Canonical(v)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	return body
}

func bodyFrame(kind approver.Kind, body json.RawMessage) approver.Frame {
	return approver.Frame{Kind: kind, Body: body}
}

func wantContains(t *testing.T, err error, code tkerr.Code, want string) {
	t.Helper()
	e := wantCode(t, err, code)
	if !strings.Contains(e.Message, want) {
		t.Errorf("message %q does not contain %q", e.Message, want)
	}
}

// The hello body is {"epoch":N}, and every other shape is refused.
func TestDecodeHello(t *testing.T) {
	got, err := approver.DecodeHello(bodyFrame(approver.KindHello, json.RawMessage(`{"epoch":7}`)))
	if err != nil {
		t.Fatalf("DecodeHello = %v, want the body", err)
	}
	if got.Epoch != 7 {
		t.Errorf("DecodeHello epoch = %d, want 7", got.Epoch)
	}
	for _, c := range []struct {
		name  string
		frame approver.Frame
		want  string
	}{
		{"wrong kind", bodyFrame(approver.KindApprove, json.RawMessage(`{"epoch":1}`)), "hello"},
		{"unknown member", bodyFrame(approver.KindHello, json.RawMessage(`{"epoch":1,"extra":true}`)), "hello body"},
		{"duplicate member", bodyFrame(approver.KindHello, json.RawMessage(`{"epoch":1,"epoch":1}`)), "canonical"},
		{"case variant", bodyFrame(approver.KindHello, json.RawMessage(`{"Epoch":1}`)), "canonical"},
		{"not canonical", bodyFrame(approver.KindHello, json.RawMessage(`{"epoch": 1}`)), "canonical"},
		{"zero epoch", bodyFrame(approver.KindHello, json.RawMessage(`{"epoch":0}`)), "epoch"},
		{"negative epoch", bodyFrame(approver.KindHello, json.RawMessage(`{"epoch":-1}`)), "epoch"},
		{"trailing value", bodyFrame(approver.KindHello, json.RawMessage(`{"epoch":1}{}`)), "more than one"},
		{"not an object", bodyFrame(approver.KindHello, json.RawMessage(`null`)), "canonical"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := approver.DecodeHello(c.frame)
			wantContains(t, err, tkerr.Internal, c.want)
		})
	}
}

// The approve body is the sealed plan, the explainer flag and the tier's
// minimum assurance (SEC-001).
func TestDecodeApprove(t *testing.T) {
	body := json.RawMessage(`{"epoch":1,"explainer_modelled":true,"min_assurance":"presence","sealed":"c2VhbGVk"}`)
	got, err := approver.DecodeApprove(bodyFrame(approver.KindApprove, body))
	if err != nil {
		t.Fatalf("DecodeApprove = %v, want the body", err)
	}
	if got.Epoch != 1 || !got.ExplainerModelled || got.MinAssurance != "presence" || string(got.Sealed) != "sealed" {
		t.Errorf("DecodeApprove = %+v, want epoch 1, modelled, presence and the sealed bytes", got)
	}
	for _, c := range []struct {
		name  string
		frame approver.Frame
		want  string
	}{
		{"wrong kind", bodyFrame(approver.KindHello, body), "approve"},
		{"unknown member", bodyFrame(approver.KindApprove,
			json.RawMessage(`{"epoch":1,"explainer_modelled":false,"extra":true,"min_assurance":"session","sealed":"c2VhbGVk"}`)), "approve body"},
		{"duplicate member", bodyFrame(approver.KindApprove,
			json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"session","min_assurance":"session","sealed":"c2VhbGVk"}`)), "canonical"},
		{"not canonical", bodyFrame(approver.KindApprove,
			json.RawMessage(`{"epoch": 1,"explainer_modelled":false,"min_assurance":"session","sealed":"c2VhbGVk"}`)), "canonical"},
		{"non-canonical base64", bodyFrame(approver.KindApprove,
			json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"session","sealed":"YR=="}`)), "canonical"},
		{"zero epoch", bodyFrame(approver.KindApprove,
			json.RawMessage(`{"epoch":0,"explainer_modelled":false,"min_assurance":"session","sealed":"c2VhbGVk"}`)), "epoch"},
		{"unknown assurance", bodyFrame(approver.KindApprove,
			json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"admin","sealed":"c2VhbGVk"}`)), "min_assurance"},
		{"empty sealed", bodyFrame(approver.KindApprove,
			json.RawMessage(`{"epoch":1,"explainer_modelled":false,"min_assurance":"session","sealed":""}`)), "sealed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := approver.DecodeApprove(c.frame)
			wantContains(t, err, tkerr.Internal, c.want)
		})
	}
}

// The result body carries the key class, the outcome, the opt-in flag, a
// refusal name or "", the retry delay, the signature and the HTTP status.
func TestDecodeResult(t *testing.T) {
	body := json.RawMessage(`{"key_class":"biometric","outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":"c2ln","status":200}`)
	got, err := approver.DecodeResult(bodyFrame(approver.KindResult, body))
	if err != nil {
		t.Fatalf("DecodeResult = %v, want the body", err)
	}
	if got.KeyClass == nil || *got.KeyClass != approver.Biometric {
		t.Errorf("DecodeResult key class = %v, want biometric", got.KeyClass)
	}
	if got.Outcome != "applied" || got.Refusal != "" || got.Status != 200 || string(got.Signature) != "sig" {
		t.Errorf("DecodeResult = %+v, want an applied biometric result", got)
	}
	null := json.RawMessage(`{"key_class":null,"outcome":"denied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`)
	nullBody, err := approver.DecodeResult(bodyFrame(approver.KindResult, null))
	if err != nil {
		t.Fatalf("DecodeResult of the null form = %v, want the body", err)
	}
	if nullBody.KeyClass != nil || nullBody.Signature != nil {
		t.Errorf("DecodeResult = %+v, want a null key class and signature", nullBody)
	}
	for _, c := range []struct {
		name  string
		frame approver.Frame
		want  string
	}{
		{"wrong kind", bodyFrame(approver.KindApprove, body), "result"},
		{"unknown member", bodyFrame(approver.KindResult,
			json.RawMessage(`{"extra":true,"key_class":null,"outcome":"denied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`)), "result body"},
		{"duplicate member", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"denied","outcome":"denied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`)), "canonical"},
		{"not canonical", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null, "outcome":"denied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`)), "canonical"},
		{"non-canonical base64", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"denied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":"YR==","status":0}`)), "canonical"},
		{"unknown outcome", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"mystery","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`)), "outcome"},
		{"refusal on an applied result", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"busy","retry_after_seconds":0,"signature":null,"status":0}`)), "refusal"},
		{"refused without a refusal", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"refused","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`)), "refusal"},
		{"unknown refusal", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"refused","password_as_presence":false,"refusal":"mystery","retry_after_seconds":0,"signature":null,"status":0}`)), "refusal"},
		{"negative status", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":-1}`)), "status"},
		{"negative retry", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":null,"outcome":"refused","password_as_presence":false,"refusal":"rate_limited","retry_after_seconds":-1,"signature":null,"status":0}`)), "retry_after_seconds"},
		{"unknown key class", bodyFrame(approver.KindResult,
			json.RawMessage(`{"key_class":"webauthn","outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":0}`)), "key_class"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := approver.DecodeResult(c.frame)
			wantContains(t, err, tkerr.Internal, c.want)
		})
	}
}

// The public_keys body is the helper's two pinned keys: a class and the 65-byte
// X9.63 point, base64-encoded.
func TestDecodePublicKeys(t *testing.T) {
	first, second := newKey(t), newKey(t)
	bodies := []approver.PublicKeyBody{
		{Class: approver.Biometric, X963: pinned(t, approver.Biometric, first).X963},
		{Class: approver.Passcode, X963: pinned(t, approver.Passcode, second).X963},
	}
	got, err := approver.DecodePublicKeys(bodyFrame(approver.KindPublicKeys, canonicalRaw(t, bodies)))
	if err != nil {
		t.Fatalf("DecodePublicKeys = %v, want the keys", err)
	}
	if len(got) != 2 || got[0].Class != approver.Biometric || got[1].Class != approver.Passcode {
		t.Fatalf("DecodePublicKeys = %+v, want biometric then passcode", got)
	}
	if !bytes.Equal(got[0].X963, bodies[0].X963) || !bytes.Equal(got[1].X963, bodies[1].X963) {
		t.Errorf("DecodePublicKeys points differ from the body")
	}
	one := canonicalRaw(t, []approver.PublicKeyBody{
		{Class: approver.Biometric, X963: bodies[0].X963},
	})
	invalidPoint := make([]byte, 65)
	invalidPoint[0] = 4
	for _, c := range []struct {
		name string
		body json.RawMessage
		want string
	}{
		{"wrong kind", nil, "public_keys"},
		{"empty list", json.RawMessage(`[]`), "no Touch ID key"},
		{"not an array", json.RawMessage(`{}`), "public_keys body"},
		{"unknown member", canonicalRaw(t, []any{map[string]any{
			"class": "biometric", "extra": true, "x963": bodies[0].X963,
		}}), "public_keys body"},
		{"duplicate member", bytes.Replace(one, []byte(`"class":"biometric"`),
			[]byte(`"class":"biometric","class":"biometric"`), 1), "canonical"},
		{"not canonical", append(json.RawMessage(` `), one...), "canonical"},
		{"unknown class", canonicalRaw(t, []approver.PublicKeyBody{
			{Class: approver.KeyClass("webauthn"), X963: bodies[0].X963},
		}), "class"},
		{"short point", canonicalRaw(t, []approver.PublicKeyBody{
			{Class: approver.Biometric, X963: bodies[0].X963[:64]},
		}), "65-byte"},
		{"wrong prefix", canonicalRaw(t, []approver.PublicKeyBody{
			{Class: approver.Biometric, X963: append([]byte{3}, bodies[0].X963[1:]...)},
		}), "65-byte"},
		{"not a point", canonicalRaw(t, []approver.PublicKeyBody{
			{Class: approver.Biometric, X963: invalidPoint},
		}), "P-256"},
		{"duplicate point", canonicalRaw(t, []approver.PublicKeyBody{
			{Class: approver.Biometric, X963: bodies[0].X963},
			{Class: approver.Passcode, X963: bodies[0].X963},
		}), "pinned twice"},
	} {
		t.Run(c.name, func(t *testing.T) {
			frame := bodyFrame(approver.KindPublicKeys, c.body)
			if c.name == "wrong kind" {
				frame = bodyFrame(approver.KindHello, canonicalRaw(t, bodies))
			}
			_, err := approver.DecodePublicKeys(frame)
			wantContains(t, err, tkerr.Internal, c.want)
		})
	}
}

// setupTagList returns n sorted, unique tags of the shape B6 allows: tag:t00,
// tag:t01, and so on.
func setupTagList(n int) []string {
	tags := make([]string, 0, n)
	for i := 0; i < n; i++ {
		tags = append(tags, fmt.Sprintf("tag:t%02d", i))
	}
	return tags
}

// The setup body is the epoch, the tags tailkeeper may manage and the tailnet
// the write client belongs to (B6). MarshalSetup writes it and ParseSetup reads
// it back, through the frame codec.
func TestSetupRoundTrip(t *testing.T) {
	body := approver.SetupBody{
		Epoch:     approver.SecurityEpoch,
		Tags:      []string{"tag:a", "tag:b"},
		TailnetID: "T1234CNTRL",
	}
	data, err := approver.MarshalSetup(body)
	if err != nil {
		t.Fatalf("MarshalSetup = %v, want a frame", err)
	}
	frame, err := approver.Decode(data)
	if err != nil {
		t.Fatalf("Decode of MarshalSetup = %v", err)
	}
	if frame.Kind != approver.KindSetup {
		t.Errorf("MarshalSetup kind = %q, want setup", frame.Kind)
	}
	got, err := approver.ParseSetup(data)
	if err != nil {
		t.Fatalf("ParseSetup = %v, want the body", err)
	}
	if !reflect.DeepEqual(got, body) {
		t.Errorf("ParseSetup = %+v, want %+v", got, body)
	}
	encoded, err := approver.Encode(frame)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	again, err := approver.ParseSetup(encoded)
	if err != nil || !reflect.DeepEqual(again, body) {
		t.Errorf("frame round trip = %+v, %v, want %+v", again, err, body)
	}
}

// Every refused setup body in the corpus is refused by Go for the reason the
// manifest names, and the accepted one parses with every field set (B6).
func TestSetupRefusals(t *testing.T) {
	type row struct {
		file   string
		accept bool
		reason string
	}
	var rows []row
	for _, entry := range readManifest(t).Files {
		if strings.HasPrefix(entry.File, "bodies/setup-") {
			rows = append(rows, row{file: entry.File, accept: entry.Accept, reason: entry.Reason})
		}
	}
	// The counts come from the manifest: the boundary cases the corpus must
	// keep are pinned by name in TestConformanceBodies and by the Swift
	// conformance test's required names, so this test can grow with the corpus
	// instead of naming a fixed size two editions in a row.
	if len(rows) == 0 {
		t.Fatal("the corpus lists no setup bodies")
	}
	accepted := 0
	for _, c := range rows {
		data := readCorpusFile(t, c.file)
		body, err := approver.ParseSetup(data)
		if c.accept {
			accepted++
			if err != nil {
				t.Errorf("%s is refused by Go: %v", c.file, err)
			}
			if body.Epoch < 1 || len(body.Tags) == 0 || body.TailnetID == "" {
				t.Errorf("%s parsed as %+v, and every setup field is set", c.file, body)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s is accepted by Go as %+v, want a refusal", c.file, body)
			continue
		}
		got := goBodyReason(err)
		if strings.Contains(tkerr.From(err).Message, "not canonical JSON") {
			// The body was refused before any body decoder ran: a duplicate
			// member makes the whole frame non-canonical, and the frame's
			// reason is the manifest's.
			got = goFrameReason(t, data, err)
		}
		if got != c.reason {
			t.Errorf("%s is refused by Go for %s, manifest says %s", c.file, got, c.reason)
		}
	}
	if accepted == 0 {
		t.Errorf("the corpus holds no accepted setup body")
	}
	if _, err := approver.ParseSetup([]byte("no")); err == nil {
		t.Error("ParseSetup accepted a frame shorter than its length prefix")
	}
}

// MarshalSetup is the Go writer, and it must not build a frame its own parser
// refuses (B6).
func TestMarshalSetupRefusesInvalid(t *testing.T) {
	for _, c := range []struct {
		name string
		body approver.SetupBody
		want string
	}{
		{"zero epoch", approver.SetupBody{Epoch: 0, Tags: []string{"tag:a"}, TailnetID: "T1234CNTRL"}, "epoch"},
		{"no tags", approver.SetupBody{Epoch: 1, Tags: []string{}, TailnetID: "T1234CNTRL"}, "tags"},
		{"17 tags", approver.SetupBody{Epoch: 1, Tags: setupTagList(17), TailnetID: "T1234CNTRL"}, "tags"},
		{"unsorted tags", approver.SetupBody{Epoch: 1, Tags: []string{"tag:b", "tag:a"}, TailnetID: "T1234CNTRL"}, "sorted"},
		{"duplicate tag", approver.SetupBody{Epoch: 1, Tags: []string{"tag:a", "tag:a"}, TailnetID: "T1234CNTRL"}, "sorted"},
		{"uppercase tag", approver.SetupBody{Epoch: 1, Tags: []string{"tag:A"}, TailnetID: "T1234CNTRL"}, "tag"},
		{"65-character tag", approver.SetupBody{Epoch: 1, Tags: []string{"tag:" + strings.Repeat("a", 65)}, TailnetID: "T1234CNTRL"}, "tag"},
		{"tailnet with a space", approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: "T1234 CNTRL"}, "tailnet ID"},
		{"empty tailnet", approver.SetupBody{Epoch: 1, Tags: []string{"tag:a"}, TailnetID: ""}, "tailnet ID"},
	} {
		t.Run(c.name, func(t *testing.T) {
			data, err := approver.MarshalSetup(c.body)
			wantContains(t, err, tkerr.Internal, c.want)
			if data != nil {
				t.Errorf("MarshalSetup returned bytes for an invalid body: %x", data)
			}
		})
	}
}

// A tag of exactly 64 tag characters is inside the rule, not outside it
// (review 1 I-7): the corpus holds the boundary as setup-tag-64, and the round
// trip reads it back, so a parser that pushes the limit down fails a named
// test and a corpus that lost the case fails before the parser ever runs.
func TestSetupRoundTripsTagAtLimit(t *testing.T) {
	body := approver.SetupBody{
		Epoch:     1,
		Tags:      []string{"tag:" + strings.Repeat("a", 64)},
		TailnetID: "T1234CNTRL",
	}
	frame, err := approver.MarshalSetup(body)
	if err != nil {
		t.Fatalf("MarshalSetup = %v, want a frame", err)
	}
	got, err := approver.ParseSetup(frame)
	if err != nil {
		t.Fatalf("ParseSetup = %v, want the body", err)
	}
	if !reflect.DeepEqual(got, body) {
		t.Errorf("ParseSetup = %+v, want %+v", got, body)
	}
	fromCorpus, err := approver.ParseSetup(readCorpusFile(t, "bodies/setup-tag-64.bin"))
	if err != nil {
		t.Fatalf("ParseSetup(setup-tag-64.bin) = %v, want the body", err)
	}
	if !reflect.DeepEqual(fromCorpus, body) {
		t.Errorf("ParseSetup(setup-tag-64.bin) = %+v, want %+v", fromCorpus, body)
	}
}

// Hyphens and digits are tag characters wherever they sit in the name, and the
// prefix is what makes the name a tag (review 1 I-7): the corpus holds the
// boundary as setup-tag-hyphen-digit, and the round trip reads it back, so a
// parser that drops either character class from the alphabet fails a named
// test and a corpus that lost the case fails before the parser ever runs.
func TestSetupRoundTripsHyphenDigitTag(t *testing.T) {
	body := approver.SetupBody{
		Epoch:     1,
		Tags:      []string{"tag:2nd-build"},
		TailnetID: "T1234CNTRL",
	}
	frame, err := approver.MarshalSetup(body)
	if err != nil {
		t.Fatalf("MarshalSetup = %v, want a frame", err)
	}
	got, err := approver.ParseSetup(frame)
	if err != nil {
		t.Fatalf("ParseSetup = %v, want the body", err)
	}
	if !reflect.DeepEqual(got, body) {
		t.Errorf("ParseSetup = %+v, want %+v", got, body)
	}
	fromCorpus, err := approver.ParseSetup(readCorpusFile(t, "bodies/setup-tag-hyphen-digit.bin"))
	if err != nil {
		t.Fatalf("ParseSetup(setup-tag-hyphen-digit.bin) = %v, want the body", err)
	}
	if !reflect.DeepEqual(fromCorpus, body) {
		t.Errorf("ParseSetup(setup-tag-hyphen-digit.bin) = %+v, want %+v", fromCorpus, body)
	}
}

// NewApprove builds the approve body Go sends: the epoch, the explainer flag,
// the tier's minimum assurance and the sealed bytes.
func TestNewApproveRoundTrips(t *testing.T) {
	frame, err := approver.NewApprove(sealedPlan, "presence", true)
	if err != nil {
		t.Fatalf("NewApprove = %v, want a frame", err)
	}
	if frame.Kind != approver.KindApprove {
		t.Fatalf("NewApprove kind = %q, want approve", frame.Kind)
	}
	got, err := approver.DecodeApprove(frame)
	if err != nil {
		t.Fatalf("DecodeApprove of NewApprove = %v", err)
	}
	want := approver.ApproveBody{
		Epoch:             approver.SecurityEpoch,
		ExplainerModelled: true,
		MinAssurance:      "presence",
		Sealed:            sealedPlan,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DecodeApprove = %+v, want %+v", got, want)
	}
	encoded, err := approver.Encode(frame)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	back, err := approver.Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	again, err := approver.DecodeApprove(back)
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Errorf("round trip = %+v, %v, want %+v", again, err, want)
	}
}

// NewHello and NewCancel build the two trivial bodies.
func TestNewHelloAndCancelRoundTrip(t *testing.T) {
	hello, err := approver.NewHello()
	if err != nil {
		t.Fatalf("NewHello = %v", err)
	}
	gotHello, err := approver.DecodeHello(hello)
	if err != nil {
		t.Fatalf("DecodeHello of NewHello = %v", err)
	}
	if gotHello.Epoch != approver.SecurityEpoch {
		t.Errorf("NewHello epoch = %d, want %d", gotHello.Epoch, approver.SecurityEpoch)
	}
	cancel, err := approver.NewCancel()
	if err != nil {
		t.Fatalf("NewCancel = %v", err)
	}
	if cancel.Kind != approver.KindCancel || string(cancel.Body) != "null" {
		t.Errorf("NewCancel = %+v, want a cancel frame with a null body", cancel)
	}
	encoded, err := approver.Encode(cancel)
	if err != nil {
		t.Fatalf("Encode of cancel: %v", err)
	}
	decoded, err := approver.Decode(encoded)
	if err != nil || decoded.Kind != approver.KindCancel {
		t.Errorf("cancel round trip = %+v, %v", decoded, err)
	}
}

// A minimum assurance the gate cannot produce is a programming error, not a
// frame to send.
func TestNewApproveRefusesUnknownAssurance(t *testing.T) {
	_, err := approver.NewApprove(sealedPlan, "admin", false)
	wantContains(t, err, tkerr.Internal, "min_assurance")
}

// A body over MaxFrame is refused before it is sent.
func TestNewApproveRefusesOversize(t *testing.T) {
	_, err := approver.NewApprove(make([]byte, approver.MaxFrame), "session", false)
	wantContains(t, err, tkerr.Internal, "64 KiB")
}

// A result without a signature approves nothing and reports no error.
func TestCheckResultNoSignature(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Passcode, key)
	got, err := approver.CheckResult([]approver.PinnedKey{pk}, testPlanID, sealedPlan,
		approver.ResultBody{Outcome: "denied", PasswordAsPresence: true}, now)
	if err != nil {
		t.Fatalf("CheckResult = %v, want no error", err)
	}
	if got != (plan.Approval{}) {
		t.Errorf("CheckResult = %+v, want no approval", got)
	}
}

// The reported key class must be the class of the key that signed. A missing
// class and a signature that does not verify are refused too.
func TestCheckResultKeyClassMismatch(t *testing.T) {
	key := newKey(t)
	bio := pinned(t, approver.Biometric, key)
	sig := signFlagged(t, key, testPlanID, sealedPlan, false)
	pass := approver.Passcode
	_, err := approver.CheckResult([]approver.PinnedKey{bio}, testPlanID, sealedPlan,
		approver.ResultBody{KeyClass: &pass, Outcome: "applied", Signature: sig}, now)
	wantContains(t, err, tkerr.SignatureInvalid, "key class")
	_, err = approver.CheckResult([]approver.PinnedKey{bio}, testPlanID, sealedPlan,
		approver.ResultBody{Outcome: "applied", Signature: sig}, now)
	wantContains(t, err, tkerr.SignatureInvalid, "key class")
	_, err = approver.CheckResult([]approver.PinnedKey{bio}, testPlanID, sealedPlan,
		approver.ResultBody{KeyClass: &pass, Outcome: "applied", Signature: []byte{1, 2, 3}}, now)
	_ = wantCode(t, err, tkerr.SignatureInvalid)
}

// A flagged result is verified over the flagged message and recorded as
// presence with passwordAsPresence.
func TestCheckResultFlagged(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Passcode, key)
	sig := signFlagged(t, key, testPlanID, sealedPlan, true)
	pass := approver.Passcode
	other := pinned(t, approver.Biometric, newKey(t))
	got, err := approver.CheckResult([]approver.PinnedKey{other, pk}, testPlanID, sealedPlan,
		approver.ResultBody{KeyClass: &pass, Outcome: "applied", PasswordAsPresence: true, Signature: sig}, now)
	if err != nil {
		t.Fatalf("CheckResult = %v, want an approval", err)
	}
	want := plan.Approval{
		Approver:           "touchid",
		Principal:          approver.Principal(pk.X963),
		Assurance:          "presence",
		At:                 now.UTC(),
		PasswordAsPresence: true,
	}
	if got != want {
		t.Errorf("CheckResult = %+v, want %+v", got, want)
	}
}

// I-1: the reported key class binds in both directions, with the flag off and
// on. A passcode key that signs a message the helper reports as biometric is
// refused just as a biometric key reported as passcode is; a check that binds
// only one direction lets a helper's report pick the assurance.
func TestXCheckResultBindsTheClassBothWays(t *testing.T) {
	for _, flagged := range []bool{false, true} {
		key := newKey(t)
		pass := pinned(t, approver.Passcode, key)
		sig := signFlagged(t, key, testPlanID, sealedPlan, flagged)
		bio := approver.Biometric
		_, err := approver.CheckResult([]approver.PinnedKey{pass}, testPlanID, sealedPlan,
			approver.ResultBody{KeyClass: &bio, Outcome: "applied", PasswordAsPresence: flagged, Signature: sig}, now)
		wantContains(t, err, tkerr.SignatureInvalid, "key class")
	}
}

// M-3: only the outcomes a run can end in carry a signature. A denied or
// refused result approves nothing, even when a pinned key verifies the bytes.
func TestXCheckResultIgnoresUnsignableOutcomes(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Passcode, key)
	sig := signFlagged(t, key, testPlanID, sealedPlan, false)
	pass := approver.Passcode
	for _, outcome := range []string{"denied", "refused"} {
		got, err := approver.CheckResult([]approver.PinnedKey{pk}, testPlanID, sealedPlan,
			approver.ResultBody{KeyClass: &pass, Outcome: outcome, Signature: sig}, now)
		if err != nil {
			t.Fatalf("%s: CheckResult = %v, want no error", outcome, err)
		}
		if got != (plan.Approval{}) {
			t.Errorf("%s: CheckResult = %+v, want no approval", outcome, got)
		}
	}
}

// M-5: NewApprove must not build a frame its own decoder refuses, whether the
// empty sealed plan is nil or an empty slice.
func TestXNewApproveRefusesEmptySealed(t *testing.T) {
	for _, sealed := range [][]byte{nil, {}} {
		_, err := approver.NewApprove(sealed, "session", false)
		wantContains(t, err, tkerr.Internal, "sealed")
	}
}

// M-3: a denied or refused result carries no signature, and a retry delay is at
// most one day. Both shapes are refused; the boundary and the accepted shapes
// stay accepted.
func TestXDecodeResultOutcomeInvariants(t *testing.T) {
	base := `{"key_class":null,"outcome":%s,"password_as_presence":false,"refusal":%s,"retry_after_seconds":%d,"signature":%s,"status":0}`
	for _, c := range []struct {
		name      string
		outcome   string
		refusal   string
		signature string
		retry     int
		want      string
	}{
		{"signature on denied", `"denied"`, `""`, `"c2ln"`, 0, "signature"},
		{"signature on refused", `"refused"`, `"busy"`, `"c2ln"`, 0, "signature"},
		{"retry over a day", `"refused"`, `"rate_limited"`, `null`, 86401, "retry_after_seconds"},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := json.RawMessage(fmt.Sprintf(base, c.outcome, c.refusal, c.retry, c.signature))
			_, err := approver.DecodeResult(bodyFrame(approver.KindResult, body))
			wantContains(t, err, tkerr.Internal, c.want)
		})
	}
	for _, c := range []struct {
		name      string
		outcome   string
		refusal   string
		signature string
		retry     int
	}{
		{"retry at the limit", `"refused"`, `"rate_limited"`, `null`, 86400},
		{"empty signature", `"applied"`, `""`, `""`, 0},
		{"run with a signature", `"applied"`, `""`, `"c2ln"`, 0},
	} {
		body := json.RawMessage(fmt.Sprintf(base, c.outcome, c.refusal, c.retry, c.signature))
		if _, err := approver.DecodeResult(bodyFrame(approver.KindResult, body)); err != nil {
			t.Errorf("%s: DecodeResult = %v, want the body", c.name, err)
		}
	}
}

// n-8: a status is 0 (no request was made) or an HTTP status between 100 and
// 599. A value below 100 and one above 599 are refused, and the edges stay
// accepted, so the helper cannot hand Go a status no response could carry.
func TestXDecodeResultStatusIsHTTPSHaped(t *testing.T) {
	base := `{"key_class":null,"outcome":"applied","password_as_presence":false,"refusal":"","retry_after_seconds":0,"signature":null,"status":%d}`
	for _, status := range []int{-1, 99, 600} {
		_, err := approver.DecodeResult(bodyFrame(approver.KindResult, json.RawMessage(fmt.Sprintf(base, status))))
		wantContains(t, err, tkerr.Internal, "status")
	}
	for _, status := range []int{0, 100, 599} {
		if _, err := approver.DecodeResult(bodyFrame(approver.KindResult, json.RawMessage(fmt.Sprintf(base, status)))); err != nil {
			t.Errorf("status %d: DecodeResult = %v, want the body", status, err)
		}
	}
}

// M-7: trailing whitespace is not the canonical body, even though a loosened
// comparison would read the same value.
func TestXDecodeHelloRefusesTrailingWhitespace(t *testing.T) {
	for _, body := range []string{`{"epoch":1} `, "{\"epoch\":1}\n", ` {"epoch":1}`} {
		_, err := approver.DecodeHello(bodyFrame(approver.KindHello, json.RawMessage(body)))
		wantContains(t, err, tkerr.Internal, "canonical")
	}
}

// The outcome names are a closed set, and no refusal name is listed twice.
func TestOutcomesAndRefusalsAreClosedSets(t *testing.T) {
	wantOutcomes := []string{"applied", "precondition_failed", "failed", "outcome_unknown", "not_run", "denied", "refused"}
	if !reflect.DeepEqual(approver.Outcomes, wantOutcomes) {
		t.Errorf("Outcomes = %v, want %v", approver.Outcomes, wantOutcomes)
	}
	seen := make(map[string]bool, len(approver.Refusals))
	for _, name := range approver.Refusals {
		if seen[name] {
			t.Errorf("Refusals lists %s twice", name)
		}
		seen[name] = true
	}
}

// The refusal names are a closed set, in the order of the Swift Messages.refusals
// list (ruling C9): the Refusal cases in snake_case, presence_unavailable (R7),
// and the fourteen setup refusals that travel under their own names.
func TestRefusalsAreTheSwiftNames(t *testing.T) {
	wantRefusals := []string{
		"unsupported_tool", "lifetime_too_long", "expired", "precondition_drift",
		"kill_switch_on", "rate_limited", "suppressed_after_deny", "daily_cap",
		"busy", "already_used", "epoch_too_old", "not_configured",
		"wrong_key_class", "state_unsaved", "presence_unavailable",
		"bad_paste", "not_authenticated", "over_scoped", "scope_missing",
		"wrong_scope", "token_failed", "store_failed", "keys_failed",
		"test_denied", "proof_failed", "already_configured", "in_progress",
		"cancelled", "undo_incomplete",
	}
	if !reflect.DeepEqual(approver.Refusals, wantRefusals) {
		t.Errorf("Refusals = %v, want %v", approver.Refusals, wantRefusals)
	}
}
