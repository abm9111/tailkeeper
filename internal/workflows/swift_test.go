package workflows

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestVerifyRunsTheSwiftApproverTestsOnMacOSOnly holds the CI leg that runs the
// approver's XCTest suite: the test-os job must run make swift-test in a step
// gated to macOS, after the Go test step, and no other job may run it. Without
// the step, the host-neutral core this slice adds never runs in CI.
func TestVerifyRunsTheSwiftApproverTestsOnMacOSOnly(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/verify.yml")
	if err != nil {
		t.Fatal(err)
	}
	var wf workflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatal(err)
	}
	j, ok := wf.Jobs["test-os"]
	if !ok {
		t.Fatal("verify.yml has no test-os job")
	}
	swiftIndex := -1
	goIndex := -1
	for i, s := range j.Steps {
		if strings.Contains(s.Run, "make swift-test") {
			if swiftIndex != -1 {
				t.Fatalf("test-os runs make swift-test in more than one step")
			}
			swiftIndex = i
			if s.If != "runner.os == 'macOS'" {
				t.Errorf("the make swift-test step is gated by %q, want %q", s.If, "runner.os == 'macOS'")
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
		t.Errorf("the make swift-test step is at position %d, before the Go test step at %d", swiftIndex, goIndex)
	}
	for name, other := range wf.Jobs {
		if name == "test-os" {
			continue
		}
		for _, s := range other.Steps {
			if strings.Contains(s.Run, "make swift-test") {
				t.Errorf("%s job runs make swift-test; the step belongs to the macOS leg of test-os only", name)
			}
		}
	}
}
