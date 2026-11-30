// Package approver verifies a Touch ID approval: the macOS helper signs a fixed
// message over the sealed plan with a Secure Enclave key, and Go checks the
// signature against the public keys pinned at setup (design §3, R6, R7). It is
// handed bytes, never a Keychain or a key file: the signature is the whole
// approval, and the gate re-checks the plan afterwards.
package approver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"time"

	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// SecurityEpoch is this binary's security epoch (R10). A peer below the epoch a
// side requires is refused.
const SecurityEpoch = 1

// MessagePrefix begins the message both sides sign and verify (R6).
const MessagePrefix = "tailkeeper-plan-v1"

// KeyClass is which Secure Enclave key approved a plan (R7): key B proves a
// current fingerprint, key P the device passcode or an Apple Watch.
type KeyClass string

// The two key classes (R7).
const (
	// Biometric is key B, whose access control invalidates it when the enrolled
	// fingerprints change.
	Biometric KeyClass = "biometric"
	// Passcode is key P, the device passcode or an Apple Watch.
	Passcode KeyClass = "passcode"
)

// Assurance maps the key class to the assurance the gate compares with the
// tier's minimum (design §8.3). A class tailkeeper does not know earns none.
func (k KeyClass) Assurance() string {
	switch k {
	case Biometric:
		return "presence"
	case Passcode:
		return "session"
	}
	return ""
}

// PinnedKey is one public key the helper handed over at setup: its class and the
// 65-byte X9.63 uncompressed P-256 point (R6). No key is read from disk.
type PinnedKey struct {
	Class KeyClass
	X963  []byte
}

// Message returns the exact bytes a Touch ID approval signs (R6): the prefix, a
// newline, the plan ID, a newline, and "sha256:" with the lowercase hex SHA-256
// of the sealed plan bytes. There is no trailing newline.
func Message(id string, sealed []byte) []byte {
	sum := sha256.Sum256(sealed)
	return []byte(MessagePrefix + "\n" + id + "\nsha256:" + hex.EncodeToString(sum[:]))
}

// Principal names the key that approved: "touchid:" and the first 16 hex digits
// of the SHA-256 of its X9.63 public key (R7).
func Principal(x963 []byte) string {
	sum := sha256.Sum256(x963)
	return "touchid:" + hex.EncodeToString(sum[:])[:16]
}

// Verify returns the approval a Touch ID signature carries. The signature covers
// Message(id, sealed), the sealed bytes exactly as the executor wrote them, and
// each pinned key is tried in turn, so the approval reports the class of the key
// that actually signed. The key set is checked first: no pinned key, a point that
// is not a valid P-256 point, the same point pinned twice, or a class outside the
// two R7 names is config_invalid, a broken setup rather than a bad signature.
// An empty signature, bytes that are not a DER-encoded ECDSA signature, and a
// signature no pinned key verifies are signature_invalid. now is recorded in UTC.
func Verify(keys []PinnedKey, id string, sealed, sigDER []byte, now time.Time) (plan.Approval, error) {
	if len(keys) == 0 {
		return plan.Approval{}, tkerr.New(tkerr.ConfigInvalid, "no Touch ID key is pinned, so no approval can be verified",
			"run the Touch ID setup again")
	}
	seen := make(map[string]struct{}, len(keys))
	publicKeys := make([]*ecdsa.PublicKey, 0, len(keys))
	for _, key := range keys {
		if key.Class != Biometric && key.Class != Passcode {
			return plan.Approval{}, tkerr.New(tkerr.ConfigInvalid,
				"a Touch ID key is pinned with the class "+string(key.Class)+", and this build knows biometric and passcode",
				"run the Touch ID setup again")
		}
		if _, duplicate := seen[string(key.X963)]; duplicate {
			return plan.Approval{}, tkerr.New(tkerr.ConfigInvalid, "the same Touch ID public key is pinned twice",
				"run the Touch ID setup again")
		}
		seen[string(key.X963)] = struct{}{}
		publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key.X963)
		if err != nil {
			return plan.Approval{}, tkerr.Wrap(tkerr.ConfigInvalid, err, "a pinned Touch ID key is not a valid P-256 public key",
				"run the Touch ID setup again")
		}
		publicKeys = append(publicKeys, publicKey)
	}
	if len(sigDER) == 0 {
		return plan.Approval{}, tkerr.New(tkerr.SignatureInvalid, "the Touch ID signature is empty",
			"approve the plan again")
	}
	if !isDERSignature(sigDER) {
		return plan.Approval{}, tkerr.New(tkerr.SignatureInvalid,
			"the Touch ID signature is not a DER-encoded ECDSA signature", "approve the plan again")
	}
	digest := sha256.Sum256(Message(id, sealed))
	for i, publicKey := range publicKeys {
		if ecdsa.VerifyASN1(publicKey, digest[:], sigDER) {
			return plan.Approval{
				Approver:  "touchid",
				Principal: Principal(keys[i].X963),
				Assurance: keys[i].Class.Assurance(),
				At:        now.UTC(),
			}, nil
		}
	}
	return plan.Approval{}, tkerr.New(tkerr.SignatureInvalid, "the Touch ID signature does not match this plan",
		"approve the plan again")
}

// isDERSignature reports whether sig is one DER-encoded ECDSA signature: an
// ASN.1 SEQUENCE of two INTEGERs with nothing after it. The check names the
// encoding before any key is tried, so a helper that sends bytes it never signed
// cannot be reported as a key mismatch.
func isDERSignature(sig []byte) bool {
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &parsed)
	return err == nil && len(rest) == 0 && parsed.R != nil && parsed.S != nil
}
