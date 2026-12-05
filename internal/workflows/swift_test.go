package workflows

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// swiftWorkflow is the part of verify.yml these tests read: the steps of each
// job and the operating systems of the test-os matrix.
type swiftWorkflow struct {
	Jobs map[string]swiftJob `yaml:"jobs"`
}

type swiftJob struct {
	Strategy struct {
		Matrix struct {
			OS []string `yaml:"os"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []step `yaml:"steps"`
	// ContinueOnError is a bool or an expression; nil when the key is absent.
	ContinueOnError any `yaml:"continue-on-error"`
}

func loadSwiftWorkflow(t *testing.T) swiftWorkflow {
	t.Helper()
	data, err := os.ReadFile("../../.github/workflows/verify.yml")
	if err != nil {
		t.Fatal(err)
	}
	var wf swiftWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

// swiftStep returns the one test-os step that runs the approver's Swift suite,
// and fails when no step or more than one step runs it.
func swiftStep(t *testing.T, j swiftJob) step {
	t.Helper()
	var found []step
	for _, s := range j.Steps {
		if strings.Contains(s.Run, "swift-test") {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		t.Fatalf("test-os runs swift-test in %d steps, want exactly one", len(found))
	}
	return found[0]
}

// TestVerifyRunsTheSwiftApproverTestsOnMacOSOnly holds the CI leg that runs the
// approver's XCTest suite: the test-os job must run make swift-test in a step
// gated to macOS, after the Go test step, and no other job may run it. Without
// the step, the host-neutral core this slice adds never runs in CI.
func TestVerifyRunsTheSwiftApproverTestsOnMacOSOnly(t *testing.T) {
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	swiftIndex := -1
	goIndex := -1
	for i, s := range j.Steps {
		if strings.Contains(s.Run, "swift-test") {
			if swiftIndex != -1 {
				t.Fatalf("test-os runs swift-test in more than one step")
			}
			swiftIndex = i
			if s.If != "runner.os == 'macOS'" {
				t.Errorf("the swift-test step is gated by %q, want %q", s.If, "runner.os == 'macOS'")
			}
		}
		if strings.Contains(s.Run, "go test") {
			goIndex = i
		}
	}
	if swiftIndex == -1 {
		t.Fatal("test-os does not run make swift-test: the approver's XCTest suite never runs in CI")
	}
	if goIndex == -1 {
		t.Fatal("test-os has no Go test step")
	}
	if swiftIndex < goIndex {
		t.Errorf("the swift-test step is at position %d, before the Go test step at %d", swiftIndex, goIndex)
	}
	for name, other := range wf.Jobs {
		if name == "test-os" {
			continue
		}
		for _, s := range other.Steps {
			if strings.Contains(s.Run, "swift-test") {
				t.Errorf("%s job runs swift-test; the step belongs to the macOS leg of test-os only", name)
			}
		}
	}
}

// requireApproverNightlyFuzzEntry holds the other CI leg this task adds: the
// approver's FuzzDecode target must have its own nightly job, or the target
// never runs at night. The Makefile's FUZZ_MIN is judged by the fuzz matrix
// test, which counts every target; this helper must not hard-code its value.
func requireApproverNightlyFuzzEntry(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile("../../.github/workflows/fuzz.yml")
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []struct {
						Pkg string `yaml:"pkg"`
						Min int    `yaml:"min"`
					} `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatal(err)
	}
	nightly, ok := wf.Jobs["nightly"]
	if !ok {
		t.Fatal("fuzz.yml has no nightly job")
	}
	listed := false
	for _, entry := range nightly.Strategy.Matrix.Include {
		if entry.Pkg == "./internal/approver" {
			listed = true
			if entry.Min != 1 {
				t.Errorf("the nightly entry for ./internal/approver says min %d, want 1", entry.Min)
			}
		}
	}
	if !listed {
		t.Fatal("the nightly fuzz matrix does not list ./internal/approver: FuzzDecode never runs at night")
	}
}

// TestSwiftStepIsExact holds the macOS leg to the one command the Makefile
// target names: a substring match would accept `make swift-test || true`, and
// the matrix must keep the runner that has a Swift toolchain.
func TestSwiftStepIsExact(t *testing.T) {
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	s := swiftStep(t, j)
	if s.Run != "make swift-test" {
		t.Errorf("the swift-test step runs %q, want %q", s.Run, "make swift-test")
	}
	if s.If != "runner.os == 'macOS'" {
		t.Errorf("the swift-test step is gated by %q, want the macOS leg", s.If)
	}
	if !slices.Contains(j.Strategy.Matrix.OS, "macos-26") {
		t.Errorf("the test-os matrix is %v, want macos-26 in it", j.Strategy.Matrix.OS)
	}
	requireApproverNightlyFuzzEntry(t)
}

// TestSwiftStepHasNoEnv refuses any value for SWIFT_TEST_FLAGS on the Swift
// step: a value there would change what CI runs. The step must carry the
// explicit empty pin, so the no-env contract is a fact of the workflow and not
// an accident of omission. Edited in the final fix round: the only other
// variable allowed is APPROVER_REQUIRE_WINDOW pinned to "1" (final review F2
// I-3), the window-session contract; any other env variable is refused.
func TestSwiftStepHasNoEnv(t *testing.T) {
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	s := swiftStep(t, j)
	if s.Env == nil {
		t.Fatal("the swift-test step has no env map: it must pin SWIFT_TEST_FLAGS to empty and APPROVER_REQUIRE_WINDOW to \"1\"")
	}
	value, pinned := s.Env["SWIFT_TEST_FLAGS"]
	if !pinned {
		t.Errorf("the swift-test step's env %v does not pin SWIFT_TEST_FLAGS: it must be set to empty", s.Env)
	} else if value != "" {
		t.Errorf("the swift-test step sets SWIFT_TEST_FLAGS=%q: the step must run the Makefile target as written", value)
	}
	window, windowPinned := s.Env["APPROVER_REQUIRE_WINDOW"]
	if !windowPinned {
		t.Errorf("the swift-test step's env %v does not pin APPROVER_REQUIRE_WINDOW: skipped window tests would read as a green run", s.Env)
	} else if window != "1" {
		t.Errorf("the swift-test step sets APPROVER_REQUIRE_WINDOW=%q: only \"1\" asks the target to refuse skipped window tests", window)
	}
	if len(s.Env) != 2 {
		t.Errorf("the swift-test step sets env %v, want only SWIFT_TEST_FLAGS pinned to empty and APPROVER_REQUIRE_WINDOW pinned to \"1\"", s.Env)
	}
}

// TestSwiftStepCannotBeSoftened refuses the two ways the macOS leg could stop
// failing the job: continue-on-error on the step, or on the whole job.
func TestSwiftStepCannotBeSoftened(t *testing.T) {
	wf := loadSwiftWorkflow(t)
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	s := swiftStep(t, j)
	if s.ContinueOnError != nil {
		t.Errorf("the swift-test step sets continue-on-error %v: a failed Swift suite would not fail the job", s.ContinueOnError)
	}
	if j.ContinueOnError != nil {
		t.Errorf("the test-os job sets continue-on-error %v: a failed Swift suite would not fail the job", j.ContinueOnError)
	}
	for name, other := range wf.Jobs {
		for _, st := range other.Steps {
			if strings.Contains(st.Run, "swift-test") && st.ContinueOnError != nil {
				t.Errorf("%s job's swift-test step (%s) sets continue-on-error %v", name, st.Name, st.ContinueOnError)
			}
		}
	}
	requireApproverNightlyFuzzEntry(t)
}
