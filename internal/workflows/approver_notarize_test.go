package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestNotarizeRefusesWhenTheBundleCheckFails holds final review F3 I-3:
// notarize.sh's release check must run before anything leaves for the notary,
// and it must fail closed — plants moved the check after the submission or
// softened it with `|| true`, and every string-level test stayed green. This
// runs the real script from a temporary copy of scripts/ with a
// check-bundle.sh that refuses, recording stubs for the four tools that talk
// to Apple or read the bundle, and requires a non-zero exit and no stub call.
// The test also holds the refusal one layer up (final F3, I-2): the control
// script the gate runs must not read an early death as a pass, so with the
// bundle check refusing, check-bundle-test.sh — through the two-bundle
// interface this task introduces — must exit non-zero and say it ended
// before every control ran. It never touches a certificate, a keychain, a
// real profile or the network: the stubs would only append a word to a file.
func TestNotarizeRefusesWhenTheBundleCheckFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("notarize.sh is a bash script; Windows has no bash to run it with")
	}
	scripts, err := os.ReadDir("../../macos/Approver/scripts")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	for _, entry := range scripts {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sh") {
			continue
		}
		data, err := os.ReadFile(filepath.Join("../../macos/Approver/scripts", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, entry.Name()), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The refusal: whatever the real check would say, this one refuses.
	if err := os.WriteFile(filepath.Join(tmp, "check-bundle.sh"), []byte("#!/bin/bash\necho \"check-bundle.sh: refused\" >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(tmp, "calls")
	for _, name := range []string{"xcrun", "ditto", "spctl", "stapler"} {
		stub := "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"${RECORD:?no record file}\"\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	app := filepath.Join(tmp, "tailkeeper Approver.app")
	if err := os.MkdirAll(filepath.Join(app, "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(tmp, "notarize.sh"), app)
	cmd.Env = append(os.Environ(),
		"APPROVER_NOTARY_PROFILE=notary-profile-name",
		"RECORD="+record,
		"PATH="+bin+":"+os.Getenv("PATH"),
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("notarize.sh succeeded although the bundle check refused: %s", out)
	}
	calls, readErr := os.ReadFile(record)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	if len(calls) != 0 {
		t.Fatalf("notarize.sh talked to the notary after a failed bundle check; the stubs recorded: %s (script output: %s)", calls, out)
	}
	// The refusal, one layer up: the same stubbing check-bundle.sh answers
	// every call of the control script with a refusal, so its first control
	// dies, and the sentinel must turn that into a failure that names
	// itself instead of a quiet usage exit.
	if out2, err2 := exec.Command("bash", filepath.Join(tmp, "check-bundle-test.sh"), app, app).CombinedOutput(); err2 == nil {
		t.Fatalf("check-bundle-test.sh succeeded although the bundle check refused every bundle: %s", out2)
	} else if !strings.Contains(string(out2), "ended before every control ran") {
		t.Fatalf("check-bundle-test.sh died early without its sentinel line: %v (%s)", err2, out2)
	}
}
