package approver_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

var now = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)

// sealedPlan is a plan's sealed bytes as the executor writes them: canonical
// JSON with its digest set, and approval and results absent (R5).
var sealedPlan = []byte(`{"digest":"sha256:00","id":"0123456789ab","version":2}`)

// testPlanID is the made-up plan ID the sealed plan above carries.
const testPlanID = "0123456789ab"

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

// pinned returns the key as the helper would hand it over: a key class and the
// X9.63 uncompressed point of a P-256 public key (R6).
func pinned(t *testing.T, class approver.KeyClass, key *ecdsa.PrivateKey) approver.PinnedKey {
	t.Helper()
	x963, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	return approver.PinnedKey{Class: class, X963: x963}
}

// sign signs the exact unflagged message R6 defines for id and sealed.
func sign(t *testing.T, key *ecdsa.PrivateKey, id string, sealed []byte) []byte {
	t.Helper()
	return signFlagged(t, key, id, sealed, false)
}

// signFlagged signs the message R6 defines, with the fourth line when the
// password-as-presence opt-in is reported (R7).
func signFlagged(t *testing.T, key *ecdsa.PrivateKey, id string, sealed []byte, passwordAsPresence bool) []byte {
	t.Helper()
	digest := sha256.Sum256(approver.Message(id, sealed, passwordAsPresence))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return sig
}

func wantCode(t *testing.T, err error, code tkerr.Code) *tkerr.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %s", code)
	}
	e := tkerr.From(err)
	if e.Code != code {
		t.Fatalf("error = %v (%s), want %s", err, e.Code, code)
	}
	return e
}

// R6: ASCII "tailkeeper-plan-v1", a newline, the plan ID, a newline, and
// "sha256:" with the hex SHA-256 of the sealed bytes, with no trailing newline.
func TestMessageIsExactBytes(t *testing.T) {
	want := "tailkeeper-plan-v1\n0123456789ab\nsha256:3f22ac63cff41ad9f2054ff9262055fcd702d0e3325db17d00c47af5eda47b57"
	if got := string(approver.Message(testPlanID, sealedPlan, false)); got != want {
		t.Fatalf("Message = %q, want %q", got, want)
	}
}

// R7: when the helper reports password-as-presence, the signed message gains
// exactly one line and nothing else, so the flag is covered by the signature.
func TestMessageFlaggedAddsOneLine(t *testing.T) {
	base := approver.Message(testPlanID, sealedPlan, false)
	flagged := approver.Message(testPlanID, sealedPlan, true)
	want := string(base) + "\n" + approver.PasswordAsPresenceLine
	if string(flagged) != want {
		t.Fatalf("flagged Message = %q, want %q", flagged, want)
	}
	if strings.HasSuffix(string(flagged), "\n") {
		t.Errorf("flagged Message ends with a newline: %q", flagged)
	}
	if string(base) == string(flagged) {
		t.Error("the flag does not change the message")
	}
}

// The unflagged message is slice 1's, byte for byte: adding the flag must not
// change what every existing approval signs.
func TestMessageUnflaggedUnchanged(t *testing.T) {
	want := "tailkeeper-plan-v1\n0123456789ab\nsha256:3f22ac63cff41ad9f2054ff9262055fcd702d0e3325db17d00c47af5eda47b57"
	if got := string(approver.Message(testPlanID, sealedPlan, false)); got != want {
		t.Fatalf("unflagged Message = %q, want %q", got, want)
	}
}

// R7: on a Mac without usable biometry the opt-in lets key P approve a presence
// tier, and the approval records that the password counted as presence.
func TestVerifyFlaggedPasscodeIsPresence(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Passcode, key)
	sig := signFlagged(t, key, testPlanID, sealedPlan, true)
	got, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, true, now)
	if err != nil {
		t.Fatalf("Verify = %v, want an approval", err)
	}
	want := plan.Approval{
		Approver:           "touchid",
		Principal:          approver.Principal(pk.X963),
		Assurance:          "presence",
		At:                 now.UTC(),
		PasswordAsPresence: true,
	}
	if got != want {
		t.Fatalf("Verify = %+v, want %+v", got, want)
	}
}

// A fingerprint approval never carries password-as-presence: key B exists to
// prove a current fingerprint, so a flagged signature under it is refused.
func TestVerifyFlaggedBiometricRefused(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	sig := signFlagged(t, key, testPlanID, sealedPlan, true)
	_, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, true, now)
	e := wantCode(t, err, tkerr.SignatureInvalid)
	if !strings.Contains(e.Message, "password-as-presence") {
		t.Errorf("message %q does not say a fingerprint approval never carries password-as-presence", e.Message)
	}
}

// The flag is inside the signature: a signature over the unflagged bytes does
// not verify with the flag reported, and the reverse holds too.
func TestVerifyFlagMismatchRefused(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Passcode, key)
	unflagged := signFlagged(t, key, testPlanID, sealedPlan, false)
	flagged := signFlagged(t, key, testPlanID, sealedPlan, true)
	if _, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, unflagged, true, now); err == nil {
		t.Error("Verify accepted an unflagged signature with the flag reported")
	} else {
		_ = wantCode(t, err, tkerr.SignatureInvalid)
	}
	if _, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, flagged, false, now); err == nil {
		t.Error("Verify accepted a flagged signature without the flag")
	} else {
		_ = wantCode(t, err, tkerr.SignatureInvalid)
	}
}

// Key B proves a current fingerprint (R7), so its approval carries presence.
func TestVerifyAcceptsBiometricAsPresence(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	sig := sign(t, key, testPlanID, sealedPlan)
	got, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, false, now)
	if err != nil {
		t.Fatalf("Verify = %v, want an approval", err)
	}
	want := plan.Approval{
		Approver:  "touchid",
		Principal: approver.Principal(pk.X963),
		Assurance: "presence",
		At:        now.UTC(),
	}
	if got != want {
		t.Fatalf("Verify = %+v, want %+v", got, want)
	}
}

// Key P is the device passcode or Watch (R7), so its approval carries session.
func TestVerifyAcceptsPasscodeAsSession(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Passcode, key)
	sig := sign(t, key, testPlanID, sealedPlan)
	got, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, false, now)
	if err != nil {
		t.Fatalf("Verify = %v, want an approval", err)
	}
	want := plan.Approval{
		Approver:  "touchid",
		Principal: approver.Principal(pk.X963),
		Assurance: "session",
		At:        now.UTC(),
	}
	if got != want {
		t.Fatalf("Verify = %+v, want %+v", got, want)
	}
}

// The signature covers the exact sealed bytes: a signature over one plan does
// not approve another plan.
func TestVerifyRefusesOtherPlanBytes(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	sig := sign(t, key, testPlanID, sealedPlan)
	other := []byte(`{"digest":"sha256:01","id":"0123456789ab","version":2}`)
	_, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, other, sig, false, now)
	_ = wantCode(t, err, tkerr.SignatureInvalid)
}

// The signed message names the plan ID as well as the bytes, so a signature
// cannot be moved to another plan that happens to hold the same bytes.
func TestVerifyRefusesOtherID(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	sig := sign(t, key, testPlanID, sealedPlan)
	_, err := approver.Verify([]approver.PinnedKey{pk}, "0123456789ac", sealedPlan, sig, false, now)
	_ = wantCode(t, err, tkerr.SignatureInvalid)
}

func TestVerifyRefusesUnpinnedKey(t *testing.T) {
	signer := newKey(t)
	other := newKey(t)
	sig := sign(t, signer, testPlanID, sealedPlan)
	_, err := approver.Verify([]approver.PinnedKey{pinned(t, approver.Biometric, other)},
		testPlanID, sealedPlan, sig, false, now)
	_ = wantCode(t, err, tkerr.SignatureInvalid)
}

// An empty signature approves nothing, and the refusal says so rather than
// reporting a mismatch with a signature that was never made.
func TestVerifyRefusesEmptySignature(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	_, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, nil, false, now)
	e := wantCode(t, err, tkerr.SignatureInvalid)
	if !strings.Contains(e.Message, "empty") {
		t.Errorf("message %q does not say the signature is empty", e.Message)
	}
}

// A signature that is not DER at all, or DER cut short, is refused as a broken
// signature with a message that names the encoding: no pinned key can verify it,
// and reporting "does not match" would hide a broken helper behind a wrong key.
func TestVerifyRefusesGarbageAndTruncatedSignatures(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	good := sign(t, key, testPlanID, sealedPlan)
	for name, sig := range map[string][]byte{
		"garbage":           {0x01, 0x02, 0x03},
		"truncated":         good[:len(good)-1],
		"an empty sequence": {0x30, 0x00},
	} {
		_, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, false, now)
		e := wantCode(t, err, tkerr.SignatureInvalid)
		if !strings.Contains(e.Message, "DER") {
			t.Errorf("%s: message %q does not say the signature is not DER", name, e.Message)
		}
	}
}

// Bytes after the DER signature are not part of it: trimming them silently would
// let a helper pass a different encoding through the same check.
func TestVerifyRefusesTrailingBytes(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Passcode, key)
	sig := append(sign(t, key, testPlanID, sealedPlan), 0x00)
	_, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, false, now)
	e := wantCode(t, err, tkerr.SignatureInvalid)
	if !strings.Contains(e.Message, "DER") {
		t.Errorf("message %q does not say the signature is not DER", e.Message)
	}
}

// The keys are tried in order, so a signature by the second key reports the
// second key's class. The whole set is validated first: one unknown class
// refuses the approval even though another key would verify it.
func TestVerifyTwoKeySetUsesTheSigningKeysClass(t *testing.T) {
	first, second := newKey(t), newKey(t)
	one := pinned(t, approver.Biometric, first)
	two := pinned(t, approver.Passcode, second)
	sig := sign(t, second, testPlanID, sealedPlan)
	got, err := approver.Verify([]approver.PinnedKey{one, two}, testPlanID, sealedPlan, sig, false, now)
	if err != nil {
		t.Fatalf("Verify with the second key signing = %v, want an approval", err)
	}
	if got.Assurance != "session" || got.Principal != approver.Principal(two.X963) {
		t.Fatalf("Verify = %+v, want the second key's session approval", got)
	}
	unknown := pinned(t, approver.KeyClass("webauthn"), newKey(t))
	_, err = approver.Verify([]approver.PinnedKey{unknown, two}, testPlanID, sealedPlan, sig, false, now)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
}

// One public key pinned twice is a broken configuration: the two copies could
// carry two classes, so the approval would depend on their order.
func TestVerifyRefusesDuplicatePoint(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	sig := sign(t, key, testPlanID, sealedPlan)
	_, err := approver.Verify([]approver.PinnedKey{pk, pk}, testPlanID, sealedPlan, sig, false, now)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
}

// A key class outside the two R7 names maps to no assurance, so the key set is
// broken rather than the signature: refuse before verifying anything.
func TestVerifyRefusesUnknownClass(t *testing.T) {
	key := newKey(t)
	sig := sign(t, key, testPlanID, sealedPlan)
	bad := pinned(t, approver.KeyClass("webauthn"), key)
	_, err := approver.Verify([]approver.PinnedKey{bad}, testPlanID, sealedPlan, sig, false, now)
	e := wantCode(t, err, tkerr.ConfigInvalid)
	if !strings.Contains(e.Message, "webauthn") {
		t.Errorf("message %q does not name the unknown class", e.Message)
	}
	empty := pinned(t, approver.KeyClass(""), key)
	_, err = approver.Verify([]approver.PinnedKey{empty}, testPlanID, sealedPlan, sig, false, now)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
}

// The principal is a known answer: the P-256 generator point has fixed bytes, so
// it must always name the same key. The principal names the point, not the class,
// so pinning that point twice is refused before any signature is tried.
func TestPrincipalKnownAnswer(t *testing.T) {
	generator, err := hex.DecodeString("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
	if err != nil {
		t.Fatalf("decode the generator point: %v", err)
	}
	if got, want := approver.Principal(generator), "touchid:698bea63dc44a344"; got != want {
		t.Fatalf("Principal of the P-256 generator = %q, want %q", got, want)
	}
	_, err = approver.Verify([]approver.PinnedKey{
		{Class: approver.Biometric, X963: generator},
		{Class: approver.Passcode, X963: generator},
	}, testPlanID, sealedPlan, nil, false, now)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
}

// A pinned key that is not a valid P-256 point is a broken configuration, not
// a bad signature: an empty point is not on the curve.
func TestVerifyRefusesBadPoint(t *testing.T) {
	key := newKey(t)
	sig := sign(t, key, testPlanID, sealedPlan)
	bad := make([]byte, 65)
	bad[0] = 4
	_, err := approver.Verify([]approver.PinnedKey{{Class: approver.Biometric, X963: bad}},
		testPlanID, sealedPlan, sig, false, now)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
}

// No pinned key at all verifies nothing; the code refuses rather than falling
// through to a signature it cannot check.
func TestVerifyRefusesAnEmptyKeySet(t *testing.T) {
	key := newKey(t)
	sig := sign(t, key, testPlanID, sealedPlan)
	_, err := approver.Verify(nil, testPlanID, sealedPlan, sig, false, now)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
}

// The principal names the key, not the plan or the moment: the same point gives
// the same principal, and a different key gives a different one.
func TestPrincipalIsStable(t *testing.T) {
	one := pinned(t, approver.Biometric, newKey(t))
	two := pinned(t, approver.Passcode, newKey(t))
	first := approver.Principal(one.X963)
	if second := approver.Principal(one.X963); second != first {
		t.Errorf("Principal of the same key = %q, then %q", first, second)
	}
	if !regexp.MustCompile(`^touchid:[0-9a-f]{16}$`).MatchString(first) {
		t.Errorf("Principal = %q, want touchid: and 16 lowercase hex digits", first)
	}
	if approver.Principal(two.X963) == first {
		t.Error("two different keys have the same principal")
	}
}

// R7: the key class decides the assurance, and a class tailkeeper does not know
// earns none.
func TestKeyClassAssurance(t *testing.T) {
	for _, c := range []struct {
		class approver.KeyClass
		want  string
	}{
		{approver.Biometric, "presence"},
		{approver.Passcode, "session"},
		{approver.KeyClass("webauthn"), ""},
	} {
		if got := c.class.Assurance(); got != c.want {
			t.Errorf("KeyClass(%q).Assurance() = %q, want %q", c.class, got, c.want)
		}
	}
}
