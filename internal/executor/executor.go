// Package executor runs a sealed plan: the parent records what it is about to do
// and spawns one child, and the child re-checks the gate, re-reads the target and
// sends only the plan's own operations (design §4 step 7, §9.5).
package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/audit"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/safefile"
	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// App is the part of app.App the executor uses. An interface, not *app.App,
// because internal/app imports internal/tools and a tool that imported
// internal/app would make an import cycle.
type App interface {
	// RecordIntent appends the write-ahead intent line and returns where it sits,
	// for the marker the child checks. The approval is the one the signer verified.
	RecordIntent(plan.Plan, plan.Approval) (plan.IntentRecord, error)
	RecordResult(plan.Plan, plan.Approval, plan.Result) error
	// GateConfig returns the gate settings and the state directory the kill
	// switch is looked for in.
	GateConfig() (config.Gate, string)
	// WriteProvider returns the selected context's write provider, when it has one.
	WriteProvider() (config.Provider, bool)
	// ContextName is the selected configuration context, passed to the child so it
	// loads the same gate settings and write provider.
	ContextName() string
}

// Spawner starts the child and returns what it wrote to standard output and
// standard error. Tests replace it with one that runs the child in process.
type Spawner func(ctx context.Context, wrapper []string, self string, args []string) (stdout, stderr []byte, err error)

// Apply loads an approved plan, re-checks the gate, claims it, records the intent,
// runs its child and records the result. A plan is single-use: the claim is taken
// before anything is spawned, so a second apply cannot write twice.
func Apply(ctx context.Context, a App, st plan.Store, id string) (plan.Plan, error) {
	return ApplyWith(ctx, a, st, id, nil)
}

// ApplyWith is Apply with an injectable spawner; nil runs the child as a real
// process. It is ApplyPendingWith with no limit on the wait, so a plan that the
// Touch ID helper approves is waited on for as long as the person takes.
func ApplyWith(ctx context.Context, a App, st plan.Store, id string, spawn Spawner) (plan.Plan, error) {
	return ApplyPendingWith(ctx, a, st, id, 0, spawn)
}

// loadPlan is the start of every apply, whatever route the plan takes: it loads the plan,
// checks that this process selected the plan's context, and refuses a plan a person denied
// (ruling C14). A denied plan is refused before its signature or the helper is looked at.
func loadPlan(a App, st plan.Store, id string) (plan.Plan, error) {
	p, err := st.Load(id)
	if err != nil {
		return plan.Plan{}, err
	}
	if name := a.ContextName(); p.Context != name {
		return plan.Plan{}, tkerr.New(tkerr.ConfigInvalid, "the plan names context "+p.Context+", but this process selected "+name,
			"select the plan's context and apply it again")
	}
	if st.Denied(id) {
		return plan.Plan{}, deniedError(id)
	}
	return p, nil
}

// ApplyPendingWith applies a plan by the route its approval takes. A plan a person
// denied is refused first, on either route (ruling C14). A plan with a signature
// beside it, or a gate with no Touch ID approver, takes the SSH route;
// a plan with no signature under a gate that names the helper takes the Touch ID
// route (applyTouchID), where pendingAfter is how long to wait before the call
// returns approval.ErrPending and the helper's session goes on (zero waits for as
// long as it takes). The SSH route does not wait on a person and ignores it.
//
// The SSH route returns the plan with its results attached. The order is the one
// the design sets (§4 step 5-7): load, check the context, the single-use marker and
// the write provider, verify the signature beside the plan, re-check the gate with
// that approval, record the intent, take the intent and single-use markers, then
// spawn. A refusal before the intent record leaves the plan unused.
//
// Once the plan is marked used, every path records and persists an outcome: a
// failed spawn, a child that could not resolve its credential, output that is not a
// result, and a result file that cannot be written. The last one still writes the
// result line to the audit log, because the write may have happened.
func ApplyPendingWith(ctx context.Context, a App, st plan.Store, id string, pendingAfter time.Duration, spawn Spawner) (plan.Plan, error) {
	p, err := loadPlan(a, st, id)
	if err != nil {
		return plan.Plan{}, err
	}
	if ap, ok := touchIDRoute(a, st, id); ok {
		return applyTouchID(ctx, a, st, p, ap, pendingAfter)
	}
	if st.Used(id) {
		return plan.Plan{}, tkerr.New(tkerr.PlanUsed, "plan "+id+" has already been used", "a plan runs once; make a new plan for another change")
	}
	if _, ok := a.WriteProvider(); !ok {
		return plan.Plan{}, tkerr.New(tkerr.CredentialClassDisabled,
			"the selected context has no write credential, so this plan cannot run",
			"configure the context's write provider as exec or oidc")
	}
	gateCfg, stateDir := a.GateConfig()
	approval, err := VerifySignature(ctx, st, gateCfg, p, time.Now())
	if err != nil {
		return plan.Plan{}, err
	}
	if err := gate.Check(p, approval, time.Now(), gateCfg, stateDir); err != nil {
		return plan.Plan{}, err
	}
	// The claim comes before the intent line, so two applies racing on one plan
	// cannot both reach a write; a claim whose intent was refused is released, so a
	// plan that never ran is not left used.
	if err := st.MarkUsed(id); err != nil {
		return plan.Plan{}, err
	}
	record, err := a.RecordIntent(p, approval)
	if err != nil {
		return plan.Plan{}, errors.Join(err, st.ReleaseUsed(id))
	}
	if err := st.MarkIntent(id, record); err != nil {
		return plan.Plan{}, errors.Join(err, st.ReleaseUsed(id))
	}
	out, errOut, spawnErr := spawnChild(ctx, a, spawn, id)
	if spawnErr != nil {
		if e, ok := tkerr.As(spawnErr); !ok || e.Code == tkerr.Internal {
			spawnErr = tkerr.Wrap(tkerr.UpstreamUnavailable, spawnErr, "the plan's child did not run",
				"check that the write provider's wrapper can start")
		}
	}
	r := plan.Result{Status: plan.StatusFailed, Detail: childDetail(errOut, codeOf(spawnErr))}
	if spawnErr == nil {
		r = resultFromChild(out, errOut)
	}
	p.Results = append(p.Results, r)
	saveErr := st.SaveResult(id, []plan.Result{r})
	recordErr := a.RecordResult(p, approval, r)
	return p, errors.Join(spawnErr, saveErr, recordErr)
}

// OutcomeError is the error an apply reports for a plan that ran: nil when its
// last result is applied, otherwise the code the result's detail names, so a
// precondition failure and a target that vanished exit 4, a signature or gate
// refusal its own code, and a failed or unknown write is outcome_unknown (exit 11)
// only when the outcome really is unknown. The detail is in the message, because
// that is what says whether the change landed.
func OutcomeError(p plan.Plan) error {
	status := plan.AppliedStatus(p)
	if status == plan.StatusApplied {
		return nil
	}
	detail := resultDetail(p)
	message := "plan " + p.ID + " " + status
	if detail != "" {
		message += ": " + detail
	}
	if status == plan.StatusFailed {
		code := tkerr.Code(detail)
		if !tkerr.Known(code) {
			code = tkerr.APIError
		}
		return tkerr.New(code, message, tkerr.ProgramHint(code))
	}
	return tkerr.New(tkerr.OutcomeUnknown, message, tkerr.ProgramHint(tkerr.OutcomeUnknown))
}

// WithResults attaches what the plan's last result says to an error raised after
// the write (a result line or result file that could not be written), so a caller
// that reports only the error still tells the owner whether the change landed.
func WithResults(err error, p plan.Plan) error {
	if err == nil || len(p.Results) == 0 {
		return err
	}
	e := tkerr.From(err)
	note := "; the last result is " + plan.AppliedStatus(p)
	if detail := resultDetail(p); detail != "" {
		note += " (" + detail + ")"
	}
	c := *e
	c.Message = sanitize.String(e.Message+note, sanitize.DefaultMax)
	return &c
}

// resultDetail is the last result's detail, trimmed and capped for a person.
func resultDetail(p plan.Plan) string {
	if len(p.Results) == 0 {
		return ""
	}
	return sanitize.String(strings.TrimSpace(p.Results[len(p.Results)-1].Detail), maxChildDetail)
}

// maxChildDetail bounds what a child's standard error adds to a result.
const maxChildDetail = 4 << 10

// resultFromChild turns the child's output into one result. An answer that cannot
// be read, or a child that failed, is outcome_unknown: the write may have landed,
// and only a read of the target can say. Standard error, capped and sanitized,
// lands in the detail.
func resultFromChild(out, stderr []byte) plan.Result {
	var r plan.Result
	if err := json.Unmarshal(lastJSONLine(out), &r); err != nil {
		return plan.Result{Status: plan.StatusOutcomeUnknown, Detail: childDetail(stderr, "the child did not report a result")}
	}
	r.Status = plan.NormaliseStatus(r.Status)
	if text := sanitize.String(strings.TrimSpace(string(stderr)), maxChildDetail); text != "" {
		if r.Detail == "" {
			r.Detail = text
		} else {
			r.Detail = sanitize.String(r.Detail+": "+text, maxChildDetail)
		}
	}
	return r
}

// childDetail is the sanitized, capped detail for a child that did not report one.
func childDetail(stderr []byte, fallback string) string {
	text := sanitize.String(strings.TrimSpace(string(stderr)), maxChildDetail)
	if text == "" {
		return fallback
	}
	return fallback + ": " + text
}

// spawnChild builds the child's argv from the write provider and runs it.
func spawnChild(ctx context.Context, a App, spawn Spawner, id string) ([]byte, []byte, error) {
	provider, ok := a.WriteProvider()
	if !ok {
		return nil, nil, tkerr.New(tkerr.CredentialClassDisabled,
			"the selected context has no write credential, so this plan cannot run",
			"configure the context's write provider as exec or oidc")
	}
	if spawn == nil {
		spawn = execSpawner
	}
	self, err := os.Executable()
	if err != nil {
		return nil, nil, tkerr.Wrap(tkerr.CredentialUnavailable, err, "cannot locate the tailkeeper binary to run the plan", "")
	}
	var wrapper []string
	if provider.Provider == "exec" {
		wrapper = provider.Command
	}
	args := []string{"__exec-plan", id}
	if name := a.ContextName(); name != "" {
		args = []string{"--context", name, "__exec-plan", id}
	}
	return spawn(ctx, wrapper, self, args)
}

// childTimeout bounds the child's whole run: a plan of one API call has no reason
// to take longer, and a child that hangs must not hold the plan open.
const childTimeout = 5 * time.Minute

// childWaitDelay bounds how long the parent waits for the child's pipes after the
// child was killed, so a grandchild that inherited them cannot hold the parent.
const childWaitDelay = 2 * time.Second

// The child's output caps (design §4 step 7): stdout carries one result line, and
// stderr is text for the result's detail, so neither may be unbounded.
const (
	maxChildStdout = 64 << 10
	maxChildStderr = 4 << 10
)

// childEnvNames is what the child inherits: the paths, the identity and the locale
// it needs to run. Nothing else, so a read credential, the privacy key or any
// other secret the parent holds cannot reach it.
var childEnvNames = []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "TZ"}

// childEnv is the child's environment: the allowlist above, and
// TAILKEEPER_REEXEC=1 exactly once, so the child knows the executor started it.
func childEnv(environ []string) []string {
	keep := make(map[string]bool, len(childEnvNames)+1)
	for _, name := range childEnvNames {
		keep[name] = true
	}
	out := make([]string, 0, len(keep)+1)
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if keep[name] {
			out = append(out, kv)
		}
	}
	return append(out, creds.EnvReexec+"=1")
}

// execSpawner runs wrapper... self args... with TAILKEEPER_REEXEC=1, so the child
// knows it was started by the executor and not typed by a person. The child gets a
// pipe on standard input, never nil and never the parent's terminal: os/exec makes
// the pipe for a non-file reader, and the child's own isatty check then sees a pipe.
// It runs in its own process group, which cancellation kills whole, and its output
// is capped.
func execSpawner(ctx context.Context, wrapper []string, self string, args []string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, childTimeout)
	defer cancel()
	argv := append(append(append([]string{}, wrapper...), self), args...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: the wrapper is the owner's configured provider and the ID is a plan ID
	cmd.Env = childEnv(os.Environ())
	cmd.Stdin = strings.NewReader("")
	out, errOut := &cappedBuffer{max: maxChildStdout}, &cappedBuffer{max: maxChildStderr}
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.WaitDelay = childWaitDelay
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd) }
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return out.Bytes(), errOut.Bytes(), tkerr.Wrap(tkerr.UpstreamUnavailable, err, "the plan's child could not be started", "")
	}
	return out.Bytes(), errOut.Bytes(), nil
}

// cappedBuffer keeps at most max bytes of what a child writes and counts the rest
// away, so a child that floods its output cannot make the parent hold it.
type cappedBuffer struct {
	buf  bytes.Buffer
	max  int
	over int
}

// Write keeps what fits and discards the rest. It always reports the whole length:
// a short write would make os/exec stop copying, and the child would block.
func (b *cappedBuffer) Write(p []byte) (int, error) {
	room := b.max - b.buf.Len()
	if room < 0 {
		room = 0
	}
	if room < len(p) {
		b.buf.Write(p[:room])
		b.over += len(p) - room
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

// Bytes is what was kept.
func (b *cappedBuffer) Bytes() []byte { return b.buf.Bytes() }

// Truncated reports whether anything was dropped.
func (b *cappedBuffer) Truncated() bool { return b.over > 0 }

// Overflow is how many bytes were dropped.
func (b *cappedBuffer) Overflow() int { return b.over }

// lastJSONLine returns the last non-empty line of out: the child writes exactly
// one result line, and a wrapper may print a banner before it.
func lastJSONLine(out []byte) []byte {
	lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if len(bytes.TrimSpace(lines[i])) > 0 {
			return bytes.TrimSpace(lines[i])
		}
	}
	return nil
}

// RunChildWith is the child's whole job: load the plan, check the gate again,
// resolve the write credential, re-read the target, write once and read it back.
// The API options let a test reach the fake. The
// child re-verifies the signature and re-runs the gate before it claims the plan,
// and it refuses a marker that names no matching write_intent line in the audit
// log. It appends its own intent line before the request and its own result line
// after; a failed intent append sends nothing.
func RunChildWith(ctx context.Context, cfg *config.Loaded, st plan.Store, id string, getenv func(string) string, opt api.Options) plan.Result {
	if cfg == nil {
		return failed("no configuration is loaded")
	}
	p, err := st.Load(id)
	if err != nil {
		return failed(codeOf(err))
	}
	marker, ok := st.Intent(id)
	if !ok {
		return failed(string(tkerr.PlanInvalid))
	}
	auditPath := cfg.AuditPath()
	if !parentIntentInLog(auditPath, marker, p) {
		return failed(string(tkerr.PlanInvalid))
	}
	approval, err := VerifySignature(ctx, st, cfg.Config.Gate, p, time.Now())
	if err != nil {
		return failed(codeOf(err))
	}
	if err := gate.Check(p, approval, time.Now(), cfg.Config.Gate, cfg.Dirs.State); err != nil {
		return failed(codeOf(err))
	}
	if err := st.ClaimRun(id); err != nil {
		return failed(codeOf(err))
	}
	log, err := audit.Open(auditPath, nil)
	if err != nil {
		return failed(codeOf(err))
	}
	if _, _, err := log.AppendRecord("write_intent", childAuditFields(p, approval, nil)); err != nil {
		// Failing closed: no line, no request.
		return failed(codeOf(err))
	}
	r := runStep(ctx, cfg, p, getenv, opt)
	if _, _, err := log.AppendRecord("write_result", childAuditFields(p, approval,
		map[string]any{"step": r.Step, "status": r.Status, "http_status": r.HTTPStatus})); err != nil {
		r.Detail = appendDetail(r.Detail, "the child could not record its result ("+codeOf(err)+")")
	}
	return r
}

// parentIntentInLog reports whether the marker names the parent's write_intent line
// for this plan: the line's position and hash, its event, its plan and its digest
// must all agree. A forged marker, or one pointing at a changed line, is refused.
func parentIntentInLog(path string, marker plan.IntentRecord, p plan.Plan) bool {
	entry, found, err := audit.Find(path, marker.Seq, marker.Hash)
	if err != nil || !found {
		return false
	}
	return entry["event"] == "write_intent" && entry["plan"] == p.ID && entry["digest"] == p.Digest
}

// childAuditFields is the closed metadata of a child's own write lines: the source
// that says a child wrote it, the plan's identifiers, the verified approval and,
// when given, the result. It never carries an argument or a result detail.
func childAuditFields(p plan.Plan, a plan.Approval, extra map[string]any) map[string]any {
	f := plan.AuditFields(p, a)
	f["source"] = "child"
	for k, v := range extra {
		f[k] = v
	}
	return f
}

// appendDetail adds a note to a result's detail, capped and sanitized.
func appendDetail(detail, note string) string {
	if detail == "" {
		return sanitize.String(note, maxChildDetail)
	}
	return sanitize.String(detail+": "+note, maxChildDetail)
}

// tagArgs is the one input this slice's child accepts.
type tagArgs struct {
	Device string   `json:"device"`
	Tags   []string `json:"tags"`
}

// runStep performs the plan's one step: check that the step is the one this slice
// runs, resolve the write credential, re-read, check the projection, write once and
// read back.
func runStep(ctx context.Context, cfg *config.Loaded, p plan.Plan, getenv func(string) string, opt api.Options) plan.Result {
	if len(p.Steps) != 1 {
		return failed("this slice runs plans of one step")
	}
	step := p.Steps[0]
	var in tagArgs
	if err := json.Unmarshal(step.Args, &in); err != nil || in.Device == "" {
		return failed("the plan's arguments are not a tag request")
	}
	if err := checkStep(step, in); err != nil {
		return failed(string(tkerr.PlanInvalid))
	}
	provider, err := writeProvider(cfg, p.Context)
	if err != nil {
		return failed(codeOf(err))
	}
	cred, err := creds.ResolveWrite(ctx, provider, creds.System{Getenv: getenv})
	if err != nil {
		return failed(codeOf(err))
	}
	// Omit tags on the token request so the write token keeps the OAuth client's
	// own owner tag (tag:tailkeeper); requesting the target tags replaces it and
	// makes Tailscale reject POST /device/{id}/tags with HTTP 400.
	w, err := api.NewWriter(ctx, p.TailnetID, cred, step.Scopes, nil, step.Operations, opt)
	if err != nil {
		return failed(codeOf(err))
	}
	current, err := w.DeviceTags(ctx, in.Device)
	if err != nil {
		return failed(codeOf(err))
	}
	sum, err := projection(current)
	if err != nil {
		return failed(codeOf(err))
	}
	if sum != step.Precondition.Value {
		return failed(string(tkerr.PreconditionFailed))
	}
	status, err := w.SetDeviceTags(ctx, in.Device, in.Tags)
	if err != nil {
		return writeFailure(ctx, w, in.Device, in.Tags, status, err)
	}
	after, err := w.DeviceTags(ctx, in.Device)
	if err != nil {
		return plan.Result{Status: plan.StatusOutcomeUnknown, HTTPStatus: status,
			Detail: fmt.Sprintf("outcome_unknown: the write was sent; the read-back failed (%s)", codeOf(err))}
	}
	if !sameTags(after, in.Tags) {
		// The API answered 2xx, but the target does not hold what the plan set. The
		// write may have landed somewhere else or been undone; only a read can say.
		return plan.Result{Status: plan.StatusOutcomeUnknown, HTTPStatus: status, Detail: "outcome_unknown: the read-back does not hold the plan's tags"}
	}
	return plan.Result{Status: plan.StatusApplied, HTTPStatus: status}
}

// checkStep refuses anything but the exact step this slice knows how to run: the
// tag planner's tool, the write credential, a projection precondition and one tag
// operation for the device the arguments name. A plan that says otherwise never
// reaches the API.
func checkStep(step plan.Step, in tagArgs) error {
	if step.Tool != "device_set_tags" || step.Credential != "write" || step.Precondition.Kind != "projection" {
		return tkerr.New(tkerr.PlanInvalid, "the plan's step is not a tag change this slice runs", "make a new plan")
	}
	want := "POST " + api.Path("device/%s/tags", in.Device)
	if len(step.Operations) != 1 || step.Operations[0] != want {
		return tkerr.New(tkerr.PlanInvalid, "the plan's operation is not the one tag write for "+in.Device, "make a new plan")
	}
	return nil
}

// writeFailure names a failed write: a 5xx or a lost transport answer is unknown,
// because the write may have landed, so the target is read once more and the
// result says which of the three it is: landed, did not land, or could not be read
// back. The underlying code is in the detail, so the owner can tell a timeout from
// a refusal.
func writeFailure(ctx context.Context, w *api.Writer, device string, tags []string, status int, err error) plan.Result {
	code := codeOf(err)
	switch {
	case status == 404 || code == string(tkerr.NotFound):
		return plan.Result{Status: plan.StatusFailed, HTTPStatus: status, Detail: string(tkerr.TargetGone)}
	case status >= 500 || status == 0:
		after, rerr := w.DeviceTags(ctx, device)
		outcome := "did not land"
		switch {
		case rerr != nil:
			outcome = "could not be read back"
		case sameTags(after, tags):
			outcome = "landed"
		}
		return plan.Result{Status: plan.StatusOutcomeUnknown, HTTPStatus: status,
			Detail: fmt.Sprintf("outcome_unknown: the change %s (%s)", outcome, code)}
	}
	return plan.Result{Status: plan.StatusFailed, HTTPStatus: status, Detail: code}
}

// writeProvider returns the plan's context's write provider.
func writeProvider(cfg *config.Loaded, context string) (config.Provider, error) {
	cctx, ok := cfg.Config.Contexts[context]
	if !ok {
		return config.Provider{}, tkerr.New(tkerr.ConfigInvalid, "the plan names a context that is not configured", "make a new plan")
	}
	if cctx.Credentials.Write == nil {
		return config.Provider{}, tkerr.New(tkerr.CredentialClassDisabled,
			"the plan's context has no write credential", "configure the context's write provider as exec or oidc")
	}
	return *cctx.Credentials.Write, nil
}

// projection is the precondition hash of a tag list.
func projection(tags []string) (string, error) {
	sorted := append([]string{}, tags...)
	sort.Strings(sorted)
	canonical, err := plan.Canonical(sorted)
	if err != nil {
		return "", tkerr.Wrap(tkerr.Internal, err, "cannot encode the tag list", "")
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func sameTags(a, b []string) bool {
	x, y := append([]string{}, a...), append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

func failed(detail string) plan.Result {
	return plan.Result{Status: plan.StatusFailed, Detail: detail}
}

func codeOf(err error) string {
	if e, ok := tkerr.As(err); ok {
		return string(e.Code)
	}
	return string(tkerr.Internal)
}

// VerifySignature reads the signature file beside a plan, verifies it against the
// configured allowed_signers file in the plan namespace, and returns the approval
// it carries (design §8.2, §9.4). The bytes it verifies are the plan as it was
// sealed, without its approval.
func VerifySignature(ctx context.Context, st plan.Store, cfg config.Gate, p plan.Plan, now time.Time) (plan.Approval, error) {
	sig, err := safefile.ReadPrivate(st.SignedPath(p.ID))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// A plan with no signature is waiting, not failed: the owner has not approved
			// it yet (design §8.5), and both surfaces report approval_required.
			return plan.Approval{}, tkerr.New(tkerr.ApprovalRequired, "plan "+p.ID+" is waiting for the owner's signature",
				"show them `tailkeeper plan show "+p.ID+"`, then run `tailkeeper plan sign "+p.ID+"`")
		}
		return plan.Approval{}, err
	}
	if cfg.AllowedSigners == "" {
		return plan.Approval{}, tkerr.New(tkerr.ConfigUnsafe, "gate.allowedSigners is not configured, so no signature can be verified",
			"set gate.allowedSigners to the absolute path of the allowed signers file")
	}
	// The signer list decides who may approve a write, so it is read the way doctor
	// reads it: a regular file the owner owns that group and others cannot write.
	allowed, err := safefile.Read(cfg.AllowedSigners, safefile.Options{Code: tkerr.ConfigUnsafe, Verify: config.OwnedBy(os.Getuid())})
	if err != nil {
		return plan.Approval{}, err
	}
	signers, err := signer.ParseAllowed(allowed)
	if err != nil {
		return plan.Approval{}, err
	}
	data, err := SealedBytes(p)
	if err != nil {
		return plan.Approval{}, err
	}
	keygen := signer.Keygen{Path: signer.Path(cfg.SSHKeygen)}
	var lastErr error
	for _, s := range signers {
		if !slices.Contains(s.Namespaces, signer.NamespacePlan) {
			continue
		}
		verified, err := keygen.Verify(ctx, cfg.AllowedSigners, s.Principal, data, sig)
		if err != nil {
			// A security key that signed without user presence is a refusal of its own,
			// not a key to fall through: a later signer must not overwrite it.
			if e, ok := tkerr.As(err); ok && e.Code == tkerr.SignatureInvalid {
				return plan.Approval{}, err
			}
			lastErr = err
			continue
		}
		return plan.Approval{Approver: "signature", Principal: verified.Principal,
			Assurance: verified.Assurance, At: now.UTC()}, nil
	}
	if lastErr != nil {
		return plan.Approval{}, lastErr
	}
	return plan.Approval{}, tkerr.New(tkerr.ConfigUnsafe, "allowed_signers lists no key for the plan namespace",
		`add a line with namespaces="`+signer.NamespacePlan+`"`)
}

// SealedBytes is the canonical plan as it was saved: no approval and no results,
// which are written beside it, but with the digest, which the file carries. A
// signature covers exactly the bytes a later apply reads from the file.
func SealedBytes(p plan.Plan) ([]byte, error) {
	q := p
	q.Approval, q.Results = nil, nil
	b, err := plan.Canonical(q)
	if err != nil {
		return nil, tkerr.Wrap(tkerr.PlanInvalid, err, "the plan cannot be encoded as canonical JSON", "make a new plan")
	}
	return b, nil
}
