package signer

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// skUserPresence is the flag bit an sk- key sets in its signature when the owner
// touched it (OpenSSH PROTOCOL.u2f).
const skUserPresence = 0x01

// Verified is what a signature proves: the principal whose key signed, and the
// assurance it earns. An sk- key that registered user presence is presence; a
// software key is session (design §8.2).
type Verified struct {
	Principal string
	Assurance string
}

// DefaultPath is the ssh-keygen tailkeeper runs when gate.sshKeygen names none.
// There is no PATH search: a signed plan is verified with the system's own binary.
const DefaultPath = "/usr/bin/ssh-keygen"

// Path is the ssh-keygen binary to run: the gate configuration's, or the system
// one. Every caller resolves it here, so no two surfaces can disagree.
func Path(configured string) string {
	if configured != "" {
		return configured
	}
	return DefaultPath
}

// Keygen runs the ssh-keygen binary. Path is resolved once by the caller. Run is
// the seam tests use to record argument lists; nil means run the binary.
type Keygen struct {
	Path string
	Run  func(ctx context.Context, path string, args []string, stdin []byte) (stdout, stderr []byte, err error)
}

// Verify checks sig over data with ssh-keygen -Y verify against allowedPath, in
// the plan namespace, with this exact argument list:
//
//	-Y verify -f <allowedPath> -I <principal> -n tailkeeper-plan -s <sigfile>
//
// The plan bytes go to stdin. After ssh-keygen accepts the signature it reads the
// SSHSIG blob itself and requires the user-presence flag for an sk- key.
func (k Keygen) Verify(ctx context.Context, allowedPath, principal string, data, sig []byte) (Verified, error) {
	if len(sig) == 0 {
		return Verified{}, tkerr.New(tkerr.SignatureRequired, "no signature was presented", "sign the plan with a key listed in allowed_signers for namespace "+NamespacePlan)
	}
	info, err := ParseSig(sig)
	if err != nil {
		return Verified{}, err
	}
	sigPath, cleanup, err := writeSignature(sig)
	if err != nil {
		return Verified{}, err
	}
	defer cleanup()
	args := []string{"-Y", "verify", "-f", allowedPath, "-I", principal, "-n", NamespacePlan, "-s", sigPath}
	_, stderr, err := k.run(ctx, args, data)
	if err != nil {
		return Verified{}, tkerr.Wrap(tkerr.SignatureRequired, err, "the signature does not verify for "+principal+": "+stderrReason(stderr), "sign the plan with a key listed in allowed_signers for namespace "+NamespacePlan)
	}
	if strings.HasPrefix(info.KeyType, "sk-") {
		if !info.HasFlags || info.Flags&skUserPresence == 0 {
			return Verified{}, tkerr.New(tkerr.SignatureInvalid, "the security key signed without user presence", "touch the security key when signing the plan")
		}
		return Verified{Principal: principal, Assurance: "presence"}, nil
	}
	return Verified{Principal: principal, Assurance: "session"}, nil
}

// Sign signs data with the key at keyPath, in the plan namespace, with this exact
// argument list:
//
//	-Y sign -f <keyPath> -n tailkeeper-plan
//
// The plan bytes go to stdin and the armour ssh-keygen writes to stdout is
// returned after it is read back as an SSHSIG blob.
func (k Keygen) Sign(ctx context.Context, keyPath string, data []byte) ([]byte, error) {
	args := []string{"-Y", "sign", "-f", keyPath, "-n", NamespacePlan}
	stdout, stderr, err := k.run(ctx, args, data)
	if err != nil {
		return nil, tkerr.Wrap(tkerr.SignatureRequired, err, "cannot sign the plan: "+stderrReason(stderr), "check that the configured signing key can sign")
	}
	if len(stdout) == 0 {
		return nil, tkerr.New(tkerr.SignatureInvalid, "ssh-keygen wrote no signature", "check that the configured signing key can sign")
	}
	if _, err := ParseSig(stdout); err != nil {
		return nil, err
	}
	return stdout, nil
}

func (k Keygen) run(ctx context.Context, args []string, stdin []byte) (stdout, stderr []byte, err error) {
	if k.Run != nil {
		return k.Run(ctx, k.Path, args, stdin)
	}
	cmd := exec.CommandContext(ctx, k.Path, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err = cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// writeSignature puts the armour in a private temporary file, because ssh-keygen
// takes a path for -s as well as one for -f.
func writeSignature(sig []byte) (path string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "tailkeeper-signature-")
	if err != nil {
		return "", nil, tkerr.Wrap(tkerr.Internal, err, "cannot create a directory for the signature", "")
	}
	path = filepath.Join(dir, "signature")
	if err := os.WriteFile(path, sig, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, tkerr.Wrap(tkerr.Internal, err, "cannot write the signature for ssh-keygen", "")
	}
	return path, func() { _ = os.RemoveAll(dir) }, nil
}

// stderrReason is the last line ssh-keygen wrote, or the generic reason when it
// wrote none: the first line is usually a banner, the last names the refusal.
func stderrReason(stderr []byte) string {
	text := strings.TrimSpace(string(stderr))
	if text == "" {
		return "ssh-keygen refused the signature"
	}
	lines := strings.Split(text, "\n")
	reason := strings.TrimSpace(lines[len(lines)-1])
	if reason == "" {
		return "ssh-keygen refused the signature"
	}
	if len(reason) > 200 {
		reason = reason[:200]
	}
	return reason
}
