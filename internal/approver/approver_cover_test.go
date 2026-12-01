package approver_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// This file holds the package's own test to the same coverage gate as the
// plan, signer, executor and gate packages: a test suite that runs outside
// `make cover-pkg` would enforce nothing.

// coverPackage is the go list pattern this file's tests hold at COVER_PKG_MIN.
const coverPackage = "./internal/approver"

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

// TestApproverTestsAreCoverGated proves the approver's own tests run inside the
// 95% gate: without the COVER_PKGS entry, `make cover-pkg` would not measure
// them and the package could pass at any coverage. The gate is only worth
// enforcing on the hardened Verify, so the test also pins the case this task
// adds: an empty key set is a broken configuration, not an unsafe one.
func TestApproverTestsAreCoverGated(t *testing.T) {
	requireCoverPkgGate(t)
	_, err := approver.Verify(nil, testPlanID, sealedPlan, nil, false, now)
	_ = wantCode(t, err, tkerr.ConfigInvalid)
}
