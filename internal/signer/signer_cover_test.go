//go:build !windows

package signer

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// wireU32 is the SSH wire format's length field.
func wireU32(n int) []byte {
	return []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// wireStr is one SSH wire-format string: a length and the bytes.
func wireStr(b []byte) []byte {
	return append(wireU32(len(b)), b...)
}

// coverArmour wraps a raw SSHSIG blob in the armour ssh-keygen writes.
func coverArmour(blob []byte) []byte {
	body := base64.StdEncoding.EncodeToString(blob)
	return []byte(armourBegin + "\n" + body + "\n" + armourEnd + "\n")
}

// sigArmour builds one SSHSIG blob with the given public key and inner signature,
// so a test can leave out exactly one field.
func sigArmour(publicKey, signature []byte) []byte {
	blob := []byte(sigMagic)
	blob = append(blob, wireU32(sigVersion)...)
	blob = append(blob, wireStr(publicKey)...)
	blob = append(blob, wireStr([]byte(NamespacePlan))...)
	blob = append(blob, wireStr(nil)...)
	blob = append(blob, wireStr([]byte("sha512"))...)
	blob = append(blob, wireStr(signature)...)
	return coverArmour(blob)
}

// keyTypeWire is a public key blob of the shape ssh-keygen writes: the key type
// first, then the key material.
func keyTypeWire(keyType string) []byte {
	return append(wireStr([]byte(keyType)), wireStr([]byte("key-material"))...)
}

// An SSHSIG armour that stops in the middle of any field is refused with
// signature_invalid, naming what is missing: the parser never guesses at a short
// signature.

// coverPackage is the go list pattern this file's tests hold at COVER_PKG_MIN.
const coverPackage = "./internal/signer"

// requireCoverPkgGate fails the test unless `make cover-pkg` runs this package's
// own tests at COVER_PKG_MIN: these tests enforce that gate, so a pass outside it
// would enforce nothing. It is the first line of every new test in this file.
func requireCoverPkgGate(t *testing.T) {
	t.Helper()
	mk, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatalf("cannot read the Makefile: %v", err)
	}
	names, minimum := false, false
	for _, line := range strings.Split(string(mk), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 3 && fields[0] == "COVER_PKGS" && fields[1] == "?=":
			for _, name := range fields[2:] {
				if name == coverPackage {
					names = true
				}
			}
		case len(fields) == 3 && fields[0] == "COVER_PKG_MIN" && fields[1] == "?=" && fields[2] == "95":
			minimum = true
		}
	}
	if !names || !minimum {
		t.Fatalf("`make cover-pkg` does not gate %s at COVER_PKG_MIN 95", coverPackage)
	}
}

func TestParseSigRefusesEachMalformedField(t *testing.T) {
	requireCoverPkgGate(t)
	ed25519 := keyTypeWire("ssh-ed25519")
	sk := keyTypeWire("sk-ssh-ed25519@openssh.com")
	versionOne := append([]byte(sigMagic), wireU32(sigVersion)...)
	withKey := append(append([]byte{}, versionOne...), wireStr(ed25519)...)
	withFields := append(append([]byte{}, withKey...), wireStr([]byte(NamespacePlan))...)
	withFields = append(withFields, wireStr(nil)...)
	withFields = append(withFields, wireStr([]byte("sha512"))...)
	cases := map[string][]byte{
		"version truncated":        coverArmour(append([]byte(sigMagic), 0, 0)),
		"version 2":                coverArmour(append([]byte(sigMagic), wireU32(2)...)),
		"no public key":            coverArmour(versionOne),
		"string length past end":   coverArmour(append(versionOne, append(wireU32(50), []byte("abc")...)...)),
		"public key only":          coverArmour(withKey),
		"no signature":             coverArmour(withFields),
		"trailing after signature": coverArmour(append(append([]byte{}, withFields...), append(wireStr([]byte("sig")), 0)...)),
		"empty public key":         sigArmour(nil, wireStr([]byte("sig"))),
		"empty inner signature":    sigArmour(ed25519, nil),
		"inner signature one part": sigArmour(ed25519, wireStr([]byte("ssh-ed25519"))),
		"sk without flags":         sigArmour(sk, append(wireStr([]byte("sk-ssh-ed25519@openssh.com")), wireStr([]byte("sig"))...)),
		"sk without counter":       sigArmour(sk, append(append(wireStr([]byte("sk-ssh-ed25519@openssh.com")), wireStr([]byte("sig"))...), 0x01)),
		"non-sk trailing bytes":    sigArmour(ed25519, append(append(wireStr([]byte("ssh-ed25519")), wireStr([]byte("sig"))...), 0x00)),
	}
	for name, armour := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSig(armour); err == nil {
				t.Fatal("ParseSig accepted a malformed signature")
			} else {
				wantCode(t, err, tkerr.SignatureInvalid)
			}
		})
	}
}

// The armour is bounded before it is decoded: an unbounded string would let a
// caller make the parser hold as much as it likes.
func TestParseSigRefusesAnOversizeSignature(t *testing.T) {
	requireCoverPkgGate(t)
	_, err := ParseSig(bytes.Repeat([]byte("A"), maxSigBytes+1))
	wantCode(t, err, tkerr.SignatureInvalid)
}

// Every surface resolves ssh-keygen through Path, so a configured binary wins and
// the system one is the fallback.
func TestKeygenPathResolvesTheConfiguredBinary(t *testing.T) {
	requireCoverPkgGate(t)
	if got := Path(""); got != DefaultPath {
		t.Errorf("Path(\"\") = %q, want %q", got, DefaultPath)
	}
	if got := Path("/opt/ssh-keygen"); got != "/opt/ssh-keygen" {
		t.Errorf("Path(configured) = %q, want the configured binary", got)
	}
}

// A missing signature is approval still to come, not a malformed one; a signature
// that is not armour is refused before ssh-keygen runs.
func TestKeygenVerifyRefusesMissingAndMalformedSignatures(t *testing.T) {
	requireCoverPkgGate(t)
	ran := false
	k := Keygen{Path: "/usr/bin/ssh-keygen", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
		ran = true
		return nil, nil, nil
	}}
	_, err := k.Verify(context.Background(), "allowed_signers", "owner@example.com", []byte("body"), nil)
	wantCode(t, err, tkerr.SignatureRequired)
	_, err = k.Verify(context.Background(), "allowed_signers", "owner@example.com", []byte("body"), []byte("not armour"))
	wantCode(t, err, tkerr.SignatureInvalid)
	if ran {
		t.Error("ssh-keygen ran for a signature that is not armour")
	}
}

// The signature is handed to ssh-keygen in a private temporary file; when that
// file cannot be made nothing is run, and the refusal says so.
func TestKeygenVerifyRefusesWhenTheSignatureFileCannotBeMade(t *testing.T) {
	requireCoverPkgGate(t)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	ran := false
	k := Keygen{Path: "/usr/bin/ssh-keygen", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
		ran = true
		return nil, nil, nil
	}}
	sig := sigArmour(keyTypeWire("ssh-ed25519"), append(wireStr([]byte("ssh-ed25519")), wireStr([]byte("sig"))...))
	_, err := k.Verify(context.Background(), "allowed_signers", "owner@example.com", []byte("body"), sig)
	wantCode(t, err, tkerr.Internal)
	if ran {
		t.Error("ssh-keygen ran without a signature file")
	}
}

// A signing failure carries the last line ssh-keygen wrote, capped, so the owner
// reads the refusal and not a banner or an unbounded message.
func TestKeygenSignReportsWhySshKeygenRefused(t *testing.T) {
	requireCoverPkgGate(t)
	long := strings.Repeat("x", 300)
	k := Keygen{Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
		return nil, []byte("a banner line\n" + long + "\n"), errors.New("exit status 1")
	}}
	_, err := k.Sign(context.Background(), "key", []byte("body"))
	wantCode(t, err, tkerr.SignatureRequired)
	e := tkerr.From(err)
	if !strings.Contains(e.Message, strings.Repeat("x", 200)) || strings.Contains(e.Message, strings.Repeat("x", 201)) {
		t.Errorf("message does not hold the first 200 bytes of ssh-keygen's last line: %q", e.Message)
	}

	k = Keygen{Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
		return nil, nil, errors.New("exit status 1")
	}}
	_, err = k.Sign(context.Background(), "key", []byte("body"))
	if e := tkerr.From(err); !strings.Contains(e.Message, "ssh-keygen refused the signature") {
		t.Errorf("a silent refusal reads %q, want the generic reason", e.Message)
	}
}

// A signer that exits zero but writes nothing, or writes something that is not an
// SSHSIG armour, is refused: a plan must not be reported signed without one.
func TestKeygenSignRefusesEmptyOrMalformedOutput(t *testing.T) {
	requireCoverPkgGate(t)
	k := Keygen{Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
		return nil, nil, nil
	}}
	_, err := k.Sign(context.Background(), "key", []byte("body"))
	wantCode(t, err, tkerr.SignatureInvalid)
	if e := tkerr.From(err); !strings.Contains(e.Message, "wrote no signature") {
		t.Errorf("message = %q, want it to say ssh-keygen wrote nothing", e.Message)
	}
	k = Keygen{Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
		return []byte("not a signature\n"), nil, nil
	}}
	_, err = k.Sign(context.Background(), "key", []byte("body"))
	wantCode(t, err, tkerr.SignatureInvalid)
}

// A line that names no key, or a key that is not base64, is refused with the line
// number: a signer entry that cannot be verified is a configuration fault.
func TestAllowedSignersRefusesALineWithoutAKeyOrBase64(t *testing.T) {
	requireCoverPkgGate(t)
	for name, line := range map[string]string{
		"principal only":  "owner@example.com\n",
		"namespaces only": "owner@example.com namespaces=\"" + NamespacePlan + "\"\n",
		"key type only":   "owner@example.com namespaces=\"" + NamespacePlan + "\" ssh-ed25519\n",
		"key not base64":  "owner@example.com namespaces=\"" + NamespacePlan + "\" ssh-ed25519 !!!not-base64!!!\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseAllowed([]byte(line))
			wantCode(t, err, tkerr.ConfigUnsafe)
			if e := tkerr.From(err); !strings.Contains(e.Message, "line 1") {
				t.Errorf("message %q does not name the line", e.Message)
			}
		})
	}
}
