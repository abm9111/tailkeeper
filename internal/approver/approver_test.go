package approver_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"regexp"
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

// sign signs the exact message R6 defines for id and sealed.
func sign(t *testing.T, key *ecdsa.PrivateKey, id string, sealed []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(approver.Message(id, sealed))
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
	if got := string(approver.Message(testPlanID, sealedPlan)); got != want {
		t.Fatalf("Message = %q, want %q", got, want)
	}
}

// Key B proves a current fingerprint (R7), so its approval carries presence.
func TestVerifyAcceptsBiometricAsPresence(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	sig := sign(t, key, testPlanID, sealedPlan)
	got, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, now)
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
	got, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, sealedPlan, sig, now)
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
	_, err := approver.Verify([]approver.PinnedKey{pk}, testPlanID, other, sig, now)
	_ = wantCode(t, err, tkerr.SignatureInvalid)
}

// The signed message names the plan ID as well as the bytes, so a signature
// cannot be moved to another plan that happens to hold the same bytes.
func TestVerifyRefusesOtherID(t *testing.T) {
	key := newKey(t)
	pk := pinned(t, approver.Biometric, key)
	sig := sign(t, key, testPlanID, sealedPlan)
	_, err := approver.Verify([]approver.PinnedKey{pk}, "0123456789ac", sealedPlan, sig, now)
	_ = wantCode(t, err, tkerr.SignatureInvalid)
}

func TestVerifyRefusesUnpinnedKey(t *testing.T) {
	signer := newKey(t)
	other := newKey(t)
	sig := sign(t, signer, testPlanID, sealedPlan)
	_, err := approver.Verify([]approver.PinnedKey{pinned(t, approver.Biometric, other)},
		testPlanID, sealedPlan, sig, now)
	_ = wantCode(t, err, tkerr.SignatureInvalid)
}

// A pinned key that is not a valid P-256 point is a broken configuration, not
// a bad signature: an empty point is not on the curve.
func TestVerifyRefusesBadPoint(t *testing.T) {
	key := newKey(t)
	sig := sign(t, key, testPlanID, sealedPlan)
	bad := make([]byte, 65)
	bad[0] = 4
	_, err := approver.Verify([]approver.PinnedKey{{Class: approver.Biometric, X963: bad}},
		testPlanID, sealedPlan, sig, now)
	_ = wantCode(t, err, tkerr.ConfigUnsafe)
}

// No pinned key at all verifies nothing; the code refuses rather than falling
// through to a signature it cannot check.
func TestVerifyRefusesAnEmptyKeySet(t *testing.T) {
	key := newKey(t)
	sig := sign(t, key, testPlanID, sealedPlan)
	_, err := approver.Verify(nil, testPlanID, sealedPlan, sig, now)
	_ = wantCode(t, err, tkerr.ConfigUnsafe)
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
