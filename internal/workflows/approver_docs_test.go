package workflows

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestTheApproverAcceptanceRunbookIsCommitted holds the runbook task 10 adds:
// docs/approver-acceptance.md exists, names every acceptance probe, marks the
// S3 rows as S3, and names no identifier-shaped value and no home path other
// than the profile directory. A runbook that named the Team ID, an identity
// or a private path would put an owner-held value into the repository.
func TestTheApproverAcceptanceRunbookIsCommitted(t *testing.T) {
	data, err := os.ReadFile("../../docs/approver-acceptance.md")
	if err != nil {
		t.Fatal("docs/approver-acceptance.md is missing: the owner has no runbook for the signed build")
	}
	doc := string(data)
	for _, probe := range []string{
		"keychain", "keys", "sign-p", "sign-b", "either", "no-second-sheet",
		"biometric-only", "exists-uiskip", "clamshell", "popup", "cleanup",
	} {
		if !strings.Contains(doc, "`"+probe+"`") {
			t.Errorf("the runbook does not name the acceptance probe %s", probe)
		}
	}
	if strings.Count(doc, "| S3 |") < 2 {
		t.Error("the runbook does not mark the two S3 manual items as S3")
	}
	if !strings.Contains(doc, "not available on this Mac") {
		t.Error("the runbook does not say which hardware rows stay open")
	}
	if identifier := regexp.MustCompile(`\b[A-Z0-9]{10,}\b`).FindString(doc); identifier != "" {
		t.Errorf("the runbook spells an identifier-shaped value: %s", identifier)
	}
	for _, home := range regexp.MustCompile(`~/[^ )`+"`"+`]+`).FindAllString(doc, -1) {
		if !strings.HasPrefix(home, "~/Library/Developer/tailkeeper") {
			t.Errorf("the runbook names a home path the profile directory is not: %s", home)
		}
	}
}

// TestTheDocsMarkSliceTwoB holds the status the docs must state once slice 2b
// has landed: the design paragraph says S2b landed and S3 open, the threat
// model says the helper's own review popup is not a boundary and names the
// runbook, and the changelog carries the unreleased 2b bullet.
func TestTheDocsMarkSliceTwoB(t *testing.T) {
	design, err := os.ReadFile("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(design)
	if !strings.Contains(doc, "**Touch ID approver: S1, S2a and S2b landed; S3 open.**") {
		t.Error("design.md does not say S2b landed and S3 open")
	}
	if strings.Contains(doc, "**Touch ID approver: S1 and S2a landed; S2b and S3 open.**") {
		t.Error("design.md still says S2b is open")
	}
	threat, err := os.ReadFile("../../docs/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	tdoc := string(threat)
	if !strings.Contains(tdoc, "review popup is not a boundary") {
		t.Error("threat-model.md does not say the review popup is not a boundary")
	}
	if !strings.Contains(tdoc, "docs/approver-acceptance.md") {
		t.Error("threat-model.md does not name the acceptance runbook")
	}
	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(changelog),
		"- Touch ID approver: review popup, settings and Remove, setup, and the macOS app (owner-built; not yet wired into tailkeeper).") {
		t.Error("CHANGELOG.md has no unreleased bullet for the slice 2b app")
	}
}
