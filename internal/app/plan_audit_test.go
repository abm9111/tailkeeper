package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// verifiedApproval is the approval a caller passes after the signer verified it.
func verifiedApproval() plan.Approval {
	return plan.Approval{Approver: "signature", Principal: "owner@example.com", Assurance: config.AssuranceSession}
}

func auditApp(t *testing.T) (*App, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), audit.FileName)
	log, err := audit.Open(path, func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	return &App{Context: "test", Tailnet: apitest.Tailnet, Audit: log, AuditPath: path, AuditReads: "metadata"}, path
}

func intentPlan() plan.Plan {
	return plan.Plan{
		Version:       plan.Version,
		ID:            "0123456789ab",
		Context:       "test",
		TailnetID:     apitest.Tailnet,
		EffectiveTier: "escalation",
		Steps: []plan.Step{{
			Tool: "device_set_tags",
			Args: json.RawMessage(`{"device":"nAAAA11CNTRL","tags":["tag:secret-project"]}`),
		}},
		Digest: "sha256:" + strings.Repeat("a", 64),
		// A plan value's own Approval field is never the authority.
		Approval: &plan.Approval{Approver: "policy", Assurance: "automation"},
	}
}

// The intent line points at the plan; it never repeats an argument. A tag is not
// personal data, but it is a value the child will write, and the device ID is an
// identifier: neither belongs in the log, which names the plan instead.
func TestIntentLineHoldsNoArgsText(t *testing.T) {
	a, path := auditApp(t)
	p := intentPlan()
	if _, err := a.RecordIntent(p, verifiedApproval()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.Contains(l, `"write_intent"`) {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("the log holds no write_intent line: %s", data)
	}
	for _, want := range []string{p.ID, p.Digest, "device_set_tags", "escalation", "signature", "session"} {
		if !strings.Contains(line, want) {
			t.Errorf("intent line %q lacks %q", line, want)
		}
	}
	for _, unwanted := range []string{"tag:secret-project", "nAAAA11CNTRL", `"tags"`, "device_set_tags\n"} {
		if strings.Contains(line, unwanted) {
			t.Errorf("intent line %q carries argument text %q", line, unwanted)
		}
	}
}

// A write is refused when its intent line is not in the log: the intent comes
// first and fails closed (design §14).
func TestRecordIntentFailsClosedWhenAuditFails(t *testing.T) {
	a, path := auditApp(t)
	if err := os.WriteFile(path, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.RecordIntent(intentPlan(), verifiedApproval())
	e := tkerr.From(err)
	if e == nil || e.Code != tkerr.AuditUnavailable {
		t.Fatalf("RecordIntent with an unreadable audit log = %v, want audit_unavailable", err)
	}
	after, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(after) != string(before) {
		t.Errorf("the log changed from %q to %q after a refused intent", before, after)
	}
}

// The result line records the plan's outcome and no free text: a detail may quote
// the API and the written values.
func TestResultLineRecordsStatusWithoutDetail(t *testing.T) {
	a, path := auditApp(t)
	p := intentPlan()
	if _, err := a.RecordIntent(p, verifiedApproval()); err != nil {
		t.Fatal(err)
	}
	r := plan.Result{Step: 0, Status: "applied", HTTPStatus: 200, Detail: "tag:secret-project"}
	if err := a.RecordResult(p, verifiedApproval(), r); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.Contains(l, `"write_result"`) {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("the log holds no write_result line: %s", data)
	}
	for _, want := range []string{p.ID, "applied", `"http_status":200`} {
		if !strings.Contains(line, want) {
			t.Errorf("result line %q lacks %q", line, want)
		}
	}
	if strings.Contains(line, "tag:secret-project") {
		t.Errorf("result line %q carries the result detail", line)
	}
}

// The write records name the PLAN's context and tailnet, not whichever context
// this process happens to have selected: the line says where the change goes.
func TestWriteRecordsCarryThePlansContextAndTailnet(t *testing.T) {
	a, path := auditApp(t)
	p := intentPlan()
	p.Context = a.Context
	p.TailnetID = "T9999CNTRL"
	if _, err := a.RecordIntent(p, verifiedApproval()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), p.TailnetID) {
		t.Errorf("the intent line does not carry the plan's tailnet %s: %s", p.TailnetID, data)
	}
}

// A plan for another context is refused before any write: the audit line would
// otherwise name a change this process did not select.
func TestRecordIntentRefusesADifferentContext(t *testing.T) {
	a, _ := auditApp(t)
	a.Context = "another"
	_, err := a.RecordIntent(intentPlan(), verifiedApproval())
	e := tkerr.From(err)
	if e == nil || e.Code != tkerr.ConfigInvalid {
		t.Fatalf("RecordIntent with a plan for another context = %v, want config_invalid", err)
	}
}

// A write is always recorded: audit.reads "none" turns off read lines, not the
// write-ahead intent.
func TestRecordIntentRefusesAuditReadsNone(t *testing.T) {
	a, _ := auditApp(t)
	a.AuditReads = "none"
	_, err := a.RecordIntent(intentPlan(), verifiedApproval())
	e := tkerr.From(err)
	if e == nil || e.Code != tkerr.ConfigInvalid {
		t.Fatalf("RecordIntent with audit.reads none = %v, want config_invalid", err)
	}
}

func TestRecordIntentRefusesWithoutAnAuditLog(t *testing.T) {
	a, _ := auditApp(t)
	a.Audit = nil
	_, err := a.RecordIntent(intentPlan(), verifiedApproval())
	e := tkerr.From(err)
	if e == nil || e.Code != tkerr.AuditUnavailable {
		t.Fatalf("RecordIntent without a log = %v, want audit_unavailable", err)
	}
}

// RecordResult waits longer for the log's lock but puts the previous wait back:
// the next read must not inherit thirty seconds.
func TestRecordResultRestoresTheLockWait(t *testing.T) {
	a, _ := auditApp(t)
	const previous = 7 * time.Second
	a.Audit.SetLockWait(previous)
	p := intentPlan()
	if _, err := a.RecordIntent(p, verifiedApproval()); err != nil {
		t.Fatal(err)
	}
	if err := a.RecordResult(p, verifiedApproval(), plan.Result{Step: 0, Status: "applied", HTTPStatus: 200}); err != nil {
		t.Fatal(err)
	}
	if got := a.Audit.LockWait(); got != previous {
		t.Errorf("lock wait after RecordResult = %s, want %s", got, previous)
	}
}

// The audit lines carry the approval the caller verified, never the Approval field
// of a plan value it was handed: a plan file cannot attribute its own approval.
func TestWriteRecordsUseTheVerifiedApprovalNotThePlanField(t *testing.T) {
	a, path := auditApp(t)
	p := intentPlan()
	verified := verifiedApproval()
	if _, err := a.RecordIntent(p, verified); err != nil {
		t.Fatal(err)
	}
	if err := a.RecordResult(p, verified, plan.Result{Step: 0, Status: "applied", HTTPStatus: 200}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	written := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if !strings.Contains(line, `"write_intent"`) && !strings.Contains(line, `"write_result"`) {
			continue
		}
		written++
		for _, want := range []string{`"approver":"signature"`, `"assurance":"session"`} {
			if !strings.Contains(line, want) {
				t.Errorf("write line %q lacks %q", line, want)
			}
		}
		if strings.Contains(line, "automation") || strings.Contains(line, `"approver":"policy"`) {
			t.Errorf("write line %q carries the plan's own Approval field", line)
		}
	}
	if written != 2 {
		t.Errorf("the log holds %d write lines, want 2: %s", written, data)
	}
}
