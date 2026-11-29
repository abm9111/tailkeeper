package signer

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// testKey is a software ed25519 key generated for one test. The private key lives
// only in the test's temporary directory and is never committed.
type testKey struct {
	keygen  string
	keyPath string
	pubLine string
	dir     string
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("/usr/bin/ssh-keygen is not installed")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	cmd := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", keyPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen failed: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return testKey{keygen: keygen, keyPath: keyPath, pubLine: strings.TrimSpace(string(pub)), dir: dir}
}

func (k testKey) allowed(t *testing.T, namespaces string) string {
	t.Helper()
	path := filepath.Join(k.dir, "allowed_signers")
	line := "owner@example.com namespaces=\"" + namespaces + "\" " + k.pubLine + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func wantCode(t *testing.T, err error, code tkerr.Code) {
	t.Helper()
	e, ok := tkerr.As(err)
	if !ok {
		t.Fatalf("error %v is not a tkerr error, want %s", err, code)
	}
	if e.Code != code {
		t.Fatalf("error code %s, want %s (%v)", e.Code, code, err)
	}
}

func TestAllowedSignersRefusesALineWithoutNamespaces(t *testing.T) {
	line := "owner@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f fixture\n"
	_, err := ParseAllowed([]byte(line))
	wantCode(t, err, tkerr.ConfigUnsafe)
}

func TestAllowedSignersKeepsNamespacesPerLine(t *testing.T) {
	_, err := ParseAllowed([]byte("# the estate's plan approvers\n\n"))
	if err != nil {
		t.Fatalf("comments and blank lines: %v", err)
	}
	signers, err := ParseAllowed(readFixture(t, "allowed_signers"))
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) != 2 {
		t.Fatalf("parsed %d signers, want 2", len(signers))
	}
	if got, want := signers[0].Namespaces, []string{"tailkeeper-plan", "tailkeeper-policy"}; !slices.Equal(got, want) {
		t.Errorf("first line namespaces = %v, want %v", got, want)
	}
	if signers[0].SK || signers[0].KeyType != "ssh-ed25519" || signers[0].Principal != "owner@example.com" {
		t.Errorf("first signer = %+v", signers[0])
	}
	if got, want := signers[1].Namespaces, []string{"tailkeeper-plan"}; !slices.Equal(got, want) {
		t.Errorf("second line namespaces = %v, want %v", got, want)
	}
	if !signers[1].SK || signers[1].KeyType != "sk-ssh-ed25519@openssh.com" {
		t.Errorf("second signer = %+v", signers[1])
	}

	withOther := "bob@example.com namespaces=\"tailkeeper-plan\",cert-authority ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n"
	signers, err = ParseAllowed([]byte(withOther))
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) != 1 || !slices.Equal(signers[0].Namespaces, []string{"tailkeeper-plan"}) || signers[0].Principal != "bob@example.com" {
		t.Errorf("a line with another option parsed as %+v", signers)
	}
}

func TestVerifyUsesFixedArgv(t *testing.T) {
	sig := readFixture(t, "soft.sig")
	data := []byte("the plan body the approver saw\n")
	const allowedPath = "testdata/allowed_signers"
	var gotPath string
	var gotArgs []string
	var gotStdin []byte
	var sigFile []byte
	k := Keygen{
		Path: "/usr/bin/ssh-keygen",
		Run: func(_ context.Context, path string, args []string, stdin []byte) ([]byte, []byte, error) {
			gotPath = path
			gotArgs = append([]string(nil), args...)
			gotStdin = append([]byte(nil), stdin...)
			if len(args) > 9 {
				sigFile, _ = os.ReadFile(args[9])
			}
			return nil, nil, nil
		},
	}
	verified, err := k.Verify(context.Background(), allowedPath, "owner@example.com", data, sig)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != k.Path {
		t.Errorf("ssh-keygen path = %q, want %q", gotPath, k.Path)
	}
	want := []string{"-Y", "verify", "-f", allowedPath, "-I", "owner@example.com", "-n", NamespacePlan, "-s"}
	if len(gotArgs) != len(want)+1 {
		t.Fatalf("argv = %q, want %d arguments", gotArgs, len(want)+1)
	}
	for i, arg := range want {
		if gotArgs[i] != arg {
			t.Errorf("argv[%d] = %q, want %q (argv %q)", i, gotArgs[i], arg, gotArgs)
		}
	}
	if !strings.HasSuffix(gotArgs[len(want)], "signature") {
		t.Errorf("signature file = %q, want a file named signature", gotArgs[len(want)])
	}
	if !bytes.Equal(sigFile, sig) {
		t.Errorf("the signature file does not hold the signature presented")
	}
	if !bytes.Equal(gotStdin, data) {
		t.Errorf("stdin = %q, want the plan bytes", gotStdin)
	}
	if verified != (Verified{Principal: "owner@example.com", Assurance: "session"}) {
		t.Errorf("Verified = %+v, want a session assurance", verified)
	}
}

func TestVerifyRealSoftwareKeyIsSession(t *testing.T) {
	key := newTestKey(t)
	allowed := key.allowed(t, NamespacePlan)
	k := Keygen{Path: key.keygen}
	data := []byte("a plan signed with a software key\n")
	ctx := context.Background()
	sig, err := k.Sign(ctx, key.keyPath, data)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := k.Verify(ctx, allowed, "owner@example.com", data, sig)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Assurance != "session" || verified.Principal != "owner@example.com" {
		t.Errorf("Verified = %+v, want session assurance for a software key", verified)
	}
	if _, err := k.Verify(ctx, allowed, "owner@example.com", []byte("another plan"), sig); err == nil {
		t.Error("a signature over other data was accepted")
	} else {
		wantCode(t, err, tkerr.SignatureRequired)
	}
}

func TestVerifyWrongNamespaceFails(t *testing.T) {
	key := newTestKey(t)
	allowed := key.allowed(t, "tailkeeper-policy")
	k := Keygen{Path: key.keygen}
	ctx := context.Background()
	data := []byte("a plan signed for the wrong namespace\n")
	sig, err := k.Sign(ctx, key.keyPath, data)
	if err != nil {
		t.Fatal(err)
	}
	_, err = k.Verify(ctx, allowed, "owner@example.com", data, sig)
	if err == nil {
		t.Fatal("a key not allowed to sign plans in this namespace was accepted")
	}
	wantCode(t, err, tkerr.SignatureRequired)
}

func TestSKWithoutPresenceIsRefused(t *testing.T) {
	sig := readFixture(t, "sk-no-presence.sig")
	k := Keygen{
		Path: "/usr/bin/ssh-keygen",
		Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
			return nil, nil, nil
		},
	}
	_, err := k.Verify(context.Background(), "testdata/allowed_signers", "owner@example.com", []byte("body"), sig)
	if err == nil {
		t.Fatal("a security-key signature without user presence was accepted")
	}
	wantCode(t, err, tkerr.SignatureInvalid)
	if e := tkerr.From(err); !strings.Contains(e.Message, "user presence") {
		t.Errorf("error %q does not name the missing user presence", e.Message)
	}
}

// A security-key signature carries flags and a uint32 counter after the inner
// signature (PROTOCOL.u2f); the parser reads both and then requires the end of the
// signature blob.
func TestParseSKSignatureReadsFlagsAndCounter(t *testing.T) {
	info, err := ParseSig(readFixture(t, "sk-presence.sig"))
	if err != nil {
		t.Fatal(err)
	}
	if info.KeyType != "sk-ssh-ed25519@openssh.com" || !info.HasFlags || info.Flags != 0x01 || info.Counter != 7 {
		t.Errorf("ParseSig = %+v, want sk-ssh-ed25519@openssh.com with flags 0x01 and counter 7", info)
	}
}

func TestSKSignatureWithDataAfterTheCounterIsRefused(t *testing.T) {
	if _, err := ParseSig(readFixture(t, "sk-trailing.sig")); err == nil {
		t.Fatal("ParseSig accepted bytes after the security-key signature's counter")
	}
}

func TestSKWithPresenceIsPresence(t *testing.T) {
	sig := readFixture(t, "sk-presence.sig")
	ran := false
	k := Keygen{
		Path: "/usr/bin/ssh-keygen",
		Run: func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
			ran = true
			return nil, nil, nil
		},
	}
	verified, err := k.Verify(context.Background(), "testdata/allowed_signers", "owner@example.com", []byte("body"), sig)
	if err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Error("ssh-keygen was not run before the presence flag was read")
	}
	if verified.Assurance != "presence" {
		t.Errorf("Assurance = %q, want presence", verified.Assurance)
	}
}

func TestParseSigRefusesGarbage(t *testing.T) {
	for _, garbage := range [][]byte{
		nil,
		[]byte("garbage"),
		[]byte("-----BEGIN SSH SIGNATURE-----\nnot base64\n-----END SSH SIGNATURE-----\n"),
		[]byte("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"),
	} {
		if _, err := ParseSig(garbage); err == nil {
			t.Errorf("ParseSig accepted %q", garbage)
		}
	}
}
