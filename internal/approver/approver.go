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

// PasswordAsPresenceLine is the fourth line of a flagged message (R7): the
// helper reports that the opt-in let a key-P approval satisfy a presence tier,
// and the signed bytes say so, so a helper bug or a rewrite in between cannot
// raise a session approval to presence silently.
const PasswordAsPresenceLine = "password-as-presence"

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

// Message returns the exact bytes a Touch ID approval signs (R6, R7): the
// prefix, a newline, the plan ID, a newline, and "sha256:" with the lowercase
// hex SHA-256 of the sealed plan bytes. When passwordAsPresence is true the
// message gains a newline and PasswordAsPresenceLine. There is no trailing
// newline either way, so the unflagged message is slice 1's byte for byte.
func Message(id string, sealed []byte, passwordAsPresence bool) []byte {
	sum := sha256.Sum256(sealed)
	message := MessagePrefix + "\n" + id + "\nsha256:" + hex.EncodeToString(sum[:])
	if passwordAsPresence {
		message += "\n" + PasswordAsPresenceLine
	}
	return []byte(message)
}

// Principal names the key that approved: "touchid:" and the first 16 hex digits
// of the SHA-256 of its X9.63 public key (R7).
func Principal(x963 []byte) string {
	sum := sha256.Sum256(x963)
	return "touchid:" + hex.EncodeToString(sum[:])[:16]
}

// Verify returns the approval a Touch ID signature carries. The signature covers
// Message(id, sealed, passwordAsPresence), the sealed bytes exactly as the
// executor wrote them, and each pinned key is tried in turn, so the approval
// reports the class of the key that actually signed. The key set is checked
// first by checkKeySet. An empty signature, bytes that are not a DER-encoded
// ECDSA signature, and a signature no pinned key verifies are
// signature_invalid. now is recorded in UTC.
//
// When passwordAsPresence is true the signed message carries the fourth line
// (R7): a passcode key that verifies it gives presence assurance with
// PasswordAsPresence set, because the opt-in let the Mac password stand in for
// a fingerprint. A biometric key that verifies a flagged message is refused:
// key B exists to prove a current fingerprint, and a fingerprint approval never
// carries password-as-presence. Without the flag the approval is exactly slice
// 1's.
func Verify(keys []PinnedKey, id string, sealed, sigDER []byte, passwordAsPresence bool, now time.Time) (plan.Approval, error) {
	approval, _, err := verify(keys, id, sealed, sigDER, passwordAsPresence, now)
	return approval, err
}

// verify is Verify with the position of the key that signed, so a caller that
// also checks the reported class compares against that key itself rather than
// looking it up by Principal (M-4): two pinned keys whose 64-bit Principal
// prefixes collided would otherwise bind the wrong class.
func verify(keys []PinnedKey, id string, sealed, sigDER []byte, passwordAsPresence bool, now time.Time) (plan.Approval, int, error) {
	publicKeys, err := checkKeySet(keys)
	if err != nil {
		return plan.Approval{}, -1, err
	}
	if len(sigDER) == 0 {
		return plan.Approval{}, -1, tkerr.New(tkerr.SignatureInvalid, "the Touch ID signature is empty",
			"approve the plan again")
	}
	if !isDERSignature(sigDER) {
		return plan.Approval{}, -1, tkerr.New(tkerr.SignatureInvalid,
			"the Touch ID signature is not a DER-encoded ECDSA signature", "approve the plan again")
	}
	digest := sha256.Sum256(Message(id, sealed, passwordAsPresence))
	for i, publicKey := range publicKeys {
		if !ecdsa.VerifyASN1(publicKey, digest[:], sigDER) {
			continue
		}
		approval := plan.Approval{
			Approver:  "touchid",
			Principal: Principal(keys[i].X963),
			Assurance: keys[i].Class.Assurance(),
			At:        now.UTC(),
		}
		if !passwordAsPresence {
			return approval, i, nil
		}
		if keys[i].Class == Biometric {
			return plan.Approval{}, -1, tkerr.New(tkerr.SignatureInvalid,
				"the Touch ID signature verifies a flagged message under a fingerprint key, and a fingerprint approval never carries password-as-presence",
				"approve the plan again with key P and the opt-in, or with key B without it")
		}
		approval.Assurance = "presence"
		approval.PasswordAsPresence = true
		return approval, i, nil
	}
	return plan.Approval{}, -1, tkerr.New(tkerr.SignatureInvalid, "the Touch ID signature does not match this plan",
		"approve the plan again")
}

// checkKeySet validates the public keys a helper handed over. No pinned key, a
// point that is not a valid P-256 point, the same point pinned twice, or a class
// outside the two R7 names is config_invalid, a broken setup rather than a bad
// signature. It returns the parsed keys in the order they were pinned, so
// Verify reports the class of the key that signed.
func checkKeySet(keys []PinnedKey) ([]*ecdsa.PublicKey, error) {
	if len(keys) == 0 {
		return nil, tkerr.New(tkerr.ConfigInvalid, "no Touch ID key is pinned, so no approval can be verified",
			"run the Touch ID setup again")
	}
	seen := make(map[string]struct{}, len(keys))
	publicKeys := make([]*ecdsa.PublicKey, 0, len(keys))
	for _, key := range keys {
		if key.Class != Biometric && key.Class != Passcode {
			return nil, tkerr.New(tkerr.ConfigInvalid,
				"a Touch ID key is pinned with the class "+string(key.Class)+", and this build knows biometric and passcode",
				"run the Touch ID setup again")
		}
		if _, duplicate := seen[string(key.X963)]; duplicate {
			return nil, tkerr.New(tkerr.ConfigInvalid, "the same Touch ID public key is pinned twice",
				"run the Touch ID setup again")
		}
		seen[string(key.X963)] = struct{}{}
		publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key.X963)
		if err != nil {
			return nil, tkerr.Wrap(tkerr.ConfigInvalid, err, "a pinned Touch ID key is not a valid P-256 public key",
				"run the Touch ID setup again")
		}
		publicKeys = append(publicKeys, publicKey)
	}
	return publicKeys, nil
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
