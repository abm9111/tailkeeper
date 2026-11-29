package gate_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// An approved plan that meets every condition passes: the check's last word is
// allow, and only the cases before it refuse.

// coverPackage is the go list pattern this file's tests hold at COVER_PKG_MIN.
const coverPackage = "./internal/gate"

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

func TestValidApprovedPlanPassesCheck(t *testing.T) {
	requireCoverPkgGate(t)
	if err := gate.Check(approved(), approval(), now, config.Gate{}, t.TempDir()); err != nil {
		t.Fatalf("Check of a valid approved plan = %v, want nil", err)
	}
	cfg := config.Gate{MinAssurance: map[string]string{"escalation": config.AssuranceSession}}
	if err := gate.Check(approved(), approval(), now, cfg, t.TempDir()); err != nil {
		t.Fatalf("Check with a session minimum and a presence approval = %v, want nil", err)
	}
}

// An assurance the code does not know is refused on its own, whatever the tier's
// minimum is: the minimum here is a known level, so the refusal is the approval's.
func TestUnknownApprovalAssuranceWithKnownMinimumStops(t *testing.T) {
	requireCoverPkgGate(t)
	a := approval()
	a.Assurance = "superuser"
	cfg := config.Gate{MinAssurance: map[string]string{"escalation": config.AssurancePresence}}
	err := gate.Check(approved(), a, now, cfg, t.TempDir())
	e := wantCode(t, err, tkerr.ApprovalDenied)
	if !strings.Contains(e.Message, "superuser") || !strings.Contains(e.Message, "assurance") {
		t.Errorf("message %q does not name the unknown assurance", e.Message)
	}
}
