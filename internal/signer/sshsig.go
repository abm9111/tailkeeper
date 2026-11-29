package signer

import (
	"encoding/base64"
	"strings"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

const (
	sigMagic    = "SSHSIG"
	sigVersion  = 1
	armourBegin = "-----BEGIN SSH SIGNATURE-----"
	armourEnd   = "-----END SSH SIGNATURE-----"
	// maxSigBytes bounds the armour accepted, so a caller cannot make the parser
	// hold an unbounded string.
	maxSigBytes = 1 << 20
)

// Sig is what tailkeeper reads from an SSHSIG armour before it decides the
// assurance a signature earns: the key type, and for a security key the flags
// byte and counter of the signature.
type Sig struct {
	KeyType  string
	Flags    byte
	Counter  uint32
	HasFlags bool
}

// ParseSig reads the SSHSIG armour ssh-keygen -Y sign writes, enough to know the
// key type and, for an sk- key, whether the key registered user presence. The
// cryptography is ssh-keygen's; this only reads the structure it produced.
func ParseSig(armoured []byte) (Sig, error) {
	if len(armoured) > maxSigBytes {
		return Sig{}, sigError("the signature is larger than tailkeeper reads")
	}
	blob, err := decodeArmour(armoured)
	if err != nil {
		return Sig{}, err
	}
	r := &sigReader{data: blob}
	magic, err := r.take(len(sigMagic))
	if err != nil || string(magic) != sigMagic {
		return Sig{}, sigError("the signature is not an SSH signature")
	}
	version, err := r.u32()
	if err != nil || version != sigVersion {
		return Sig{}, sigError("the signature version is not supported")
	}
	publicKey, err := r.str()
	if err != nil {
		return Sig{}, sigError("the signature has no public key")
	}
	fields := []string{"namespace", "reserved field", "hash algorithm"}
	for _, field := range fields {
		if _, err := r.str(); err != nil {
			return Sig{}, sigError("the signature has no " + field)
		}
	}
	signature, err := r.str()
	if err != nil {
		return Sig{}, sigError("the signature has no signature value")
	}
	if r.remaining() != 0 {
		return Sig{}, sigError("the signature has bytes after its signature value")
	}
	keyType, err := firstString(publicKey)
	if err != nil {
		return Sig{}, err
	}
	return parseSigBlob(keyType, signature)
}

// parseSigBlob reads the wire-format signature: an algorithm, the signature
// value and, for a security key, one byte of flags and a uint32 counter after them
// (ssh-ed25519-sk.c, PROTOCOL.u2f). Both are read, so a signature that stops after
// its flags is refused rather than misread.
func parseSigBlob(keyType string, blob []byte) (Sig, error) {
	sr := &sigReader{data: blob}
	if _, err := sr.str(); err != nil {
		return Sig{}, sigError("the signature has no algorithm")
	}
	if _, err := sr.str(); err != nil {
		return Sig{}, sigError("the signature has no signature value")
	}
	if strings.HasPrefix(keyType, "sk-") {
		flags, err := sr.byte()
		if err != nil {
			return Sig{}, sigError("the security-key signature has no flags byte")
		}
		counter, err := sr.u32()
		if err != nil {
			return Sig{}, sigError("the security-key signature has no counter")
		}
		if sr.remaining() != 0 {
			return Sig{}, sigError("the signature has bytes after its counter")
		}
		return Sig{KeyType: keyType, Flags: flags, Counter: counter, HasFlags: true}, nil
	}
	if sr.remaining() != 0 {
		return Sig{}, sigError("the signature has bytes after its signature value")
	}
	return Sig{KeyType: keyType}, nil
}

func decodeArmour(armoured []byte) ([]byte, error) {
	text := strings.TrimSpace(string(armoured))
	if !strings.HasPrefix(text, armourBegin) || !strings.HasSuffix(text, armourEnd) {
		return nil, sigError("the signature is not SSH signature armour")
	}
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(text, armourBegin), armourEnd))
	body = strings.Join(strings.Fields(body), "")
	blob, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, sigError("the signature armour is not base64")
	}
	return blob, nil
}

// sigReader reads the SSH wire format: a uint32 length followed by that many bytes
// for every string.
type sigReader struct {
	data []byte
	off  int
}

func (r *sigReader) remaining() int { return len(r.data) - r.off }

func (r *sigReader) take(n int) ([]byte, error) {
	if n < 0 || r.remaining() < n {
		return nil, sigError("the signature ends in the middle of a field")
	}
	out := r.data[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *sigReader) byte() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *sigReader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), nil
}

func (r *sigReader) str() ([]byte, error) {
	size, err := r.u32()
	if err != nil {
		return nil, err
	}
	n := int64(size)
	if n > int64(r.remaining()) {
		return nil, sigError("the signature ends in the middle of a field")
	}
	return r.take(int(n))
}

func firstString(blob []byte) (string, error) {
	r := &sigReader{data: blob}
	value, err := r.str()
	if err != nil || len(value) == 0 {
		return "", sigError("the signature's public key is malformed")
	}
	return string(value), nil
}

func sigError(message string) error {
	return tkerr.New(tkerr.SignatureInvalid, message, "sign the plan again; a signature is the armour `ssh-keygen -Y sign` writes")
}
