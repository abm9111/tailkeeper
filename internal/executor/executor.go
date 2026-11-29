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
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/safefile"
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// App is the part of app.App the executor uses. An interface, not *app.App,
// because internal/app imports internal/tools and a tool that imported
// internal/app would make an import cycle.
type App interface {
	RecordIntent(plan.Plan) error
	RecordResult(plan.Plan, plan.Result) error
	// GateConfig returns the gate settings and the state directory the kill
	// switch is looked for in.
	GateConfig() (config.Gate, string)
	// WriteProvider returns the selected context's write provider, when it has one.
	WriteProvider() (config.Provider, bool)
	// ContextName is the selected configuration context, passed to the child so it
	// loads the same gate settings and write provider.
	ContextName() string
}

// Spawner starts the child and returns what it wrote to standard output. Tests
// replace it with one that runs the child in process.
type Spawner func(ctx context.Context, wrapper []string, self string, args []string) (stdout []byte, err error)

// Apply loads an approved plan, re-checks the gate, claims it, records the intent,
// runs its child and records the result. A plan is single-use: the claim is taken
// before anything is spawned, so a second apply cannot write twice.
func Apply(ctx context.Context, a App, st plan.Store, id string) (plan.Plan, error) {
	return ApplyWith(ctx, a, st, id, nil)
}

// ApplyWith is Apply with an injectable spawner; nil runs the child as a real
// process. It returns the plan with its results attached.
func ApplyWith(ctx context.Context, a App, st plan.Store, id string, spawn Spawner) (plan.Plan, error) {
	p, err := st.Load(id)
	if err != nil {
		return plan.Plan{}, err
	}
	gateCfg, stateDir := a.GateConfig()
	if err := gate.Check(p, planApproval(p), time.Now(), gateCfg, stateDir); err != nil {
		return plan.Plan{}, err
	}
	if err := st.MarkUsed(id); err != nil {
		return plan.Plan{}, err
	}
	if err := a.RecordIntent(p); err != nil {
		return plan.Plan{}, err
	}
	out, err := spawnChild(ctx, a, spawn, id)
	if err != nil {
		r := plan.Result{Status: "outcome_unknown", Detail: "the child did not report a result"}
		_ = a.RecordResult(p, r)
		return plan.Plan{}, err
	}
	var r plan.Result
	line := lastJSONLine(out)
	if err := json.Unmarshal(line, &r); err != nil {
		return plan.Plan{}, tkerr.Wrap(tkerr.Internal, err, "the plan's child wrote no result line", "this is a tailkeeper bug; report it")
	}
	if err := a.RecordResult(p, r); err != nil {
		return plan.Plan{}, err
	}
	p.Results = append(p.Results, r)
	return p, nil
}

// spawnChild builds the child's argv from the write provider and runs it.
func spawnChild(ctx context.Context, a App, spawn Spawner, id string) ([]byte, error) {
	provider, ok := a.WriteProvider()
	if !ok {
		return nil, tkerr.New(tkerr.CredentialClassDisabled,
			"the selected context has no write credential, so this plan cannot run",
			"configure the context's write provider as exec or oidc")
	}
	if spawn == nil {
		spawn = execSpawner
	}
	self, err := os.Executable()
	if err != nil {
		return nil, tkerr.Wrap(tkerr.CredentialUnavailable, err, "cannot locate the tailkeeper binary to run the plan", "")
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

// execSpawner runs wrapper... self args... with TAILKEEPER_REEXEC=1, so the child
// knows it was started by the executor and not typed by a person.
func execSpawner(ctx context.Context, wrapper []string, self string, args []string) ([]byte, error) {
	argv := append(append(append([]string{}, wrapper...), self), args...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: the wrapper is the owner's configured provider and the ID is a plan ID
	cmd.Env = reexecEnv(os.Environ())
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.Bytes(), tkerr.Wrap(tkerr.UpstreamUnavailable, err, "the plan's child failed", "read the target; the result says whether the change landed")
	}
	return out.Bytes(), nil
}

// reexecEnv replaces every TAILKEEPER_REEXEC entry with 1, so a duplicate from
// the parent environment cannot leave the child looking directly invoked.
func reexecEnv(environ []string) []string {
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, creds.EnvReexec+"=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, creds.EnvReexec+"=1")
}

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

// RunChild is the child's whole job: load the plan, check the gate again, resolve
// the write credential, re-read the target, write once and read it back.
func RunChild(ctx context.Context, cfg *config.Loaded, st plan.Store, id string, getenv func(string) string) plan.Result {
	return RunChildWith(ctx, cfg, st, id, getenv, api.Options{})
}

// RunChildWith is RunChild with the API options tests use to reach the fake.
func RunChildWith(ctx context.Context, cfg *config.Loaded, st plan.Store, id string, getenv func(string) string, opt api.Options) plan.Result {
	if cfg == nil {
		return failed("no configuration is loaded")
	}
	p, err := st.Load(id)
	if err != nil {
		return failed(codeOf(err))
	}
	if err := gate.Check(p, planApproval(p), time.Now(), cfg.Config.Gate, cfg.Dirs.State); err != nil {
		return failed(codeOf(err))
	}
	return runStep(ctx, cfg, p, getenv, opt)
}

// runStep performs the plan's one step: resolve the write credential, re-read,
// check the projection, write once and read back.
func runStep(ctx context.Context, cfg *config.Loaded, p plan.Plan, getenv func(string) string, opt api.Options) plan.Result {
	if len(p.Steps) != 1 {
		return failed("this slice runs plans of one step")
	}
	step := p.Steps[0]
	var in struct {
		Device string   `json:"device"`
		Tags   []string `json:"tags"`
	}
	if err := json.Unmarshal(step.Args, &in); err != nil || in.Device == "" {
		return failed("the plan's arguments are not a tag request")
	}
	provider, err := writeProvider(cfg, p.Context)
	if err != nil {
		return failed(codeOf(err))
	}
	cred, err := creds.ResolveWrite(ctx, provider, creds.System{Getenv: getenv})
	if err != nil {
		return failed(codeOf(err))
	}
	w, err := api.NewWriter(ctx, p.TailnetID, cred, step.Scopes, in.Tags, step.Operations, opt)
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
		return plan.Result{Status: "outcome_unknown", HTTPStatus: status, Detail: "the write was sent; the read-back failed"}
	}
	if !sameTags(after, in.Tags) {
		return plan.Result{Status: "failed", HTTPStatus: status, Detail: "the read-back does not hold the plan's tags"}
	}
	return plan.Result{Status: "applied", HTTPStatus: status}
}

// writeFailure names a failed write: a 5xx or a lost transport answer is unknown,
// because the write may have landed, so the target is read once more.
func writeFailure(ctx context.Context, w *api.Writer, device string, tags []string, status int, err error) plan.Result {
	code := codeOf(err)
	switch {
	case status == 404 || code == string(tkerr.NotFound):
		return plan.Result{Status: "failed", HTTPStatus: status, Detail: string(tkerr.TargetGone)}
	case status >= 500 || status == 0:
		after, rerr := w.DeviceTags(ctx, device)
		landed := rerr == nil && sameTags(after, tags)
		return plan.Result{Status: "outcome_unknown", HTTPStatus: status,
			Detail: fmt.Sprintf("outcome_unknown: the change %s", landedText(landed))}
	}
	return plan.Result{Status: "failed", HTTPStatus: status, Detail: code}
}

func landedText(landed bool) string {
	if landed {
		return "landed"
	}
	return "did not land"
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

// planApproval is the approval a plan carries today. Task 13 replaces it with the
// result of verifying the signature beside the plan; until then it keeps the
// parent and child passing an approval to gate.Check rather than letting the gate
// read the plan file.
func planApproval(p plan.Plan) plan.Approval {
	if p.Approval == nil {
		return plan.Approval{}
	}
	return *p.Approval
}

func failed(detail string) plan.Result {
	return plan.Result{Status: "failed", Detail: detail}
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
	path := st.SignedPath(p.ID)
	if path == "" {
		return plan.Approval{}, tkerr.New(tkerr.SignatureRequired, "the plan ID names no signature", "make a new plan")
	}
	sig, err := safefile.ReadPrivate(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return plan.Approval{}, tkerr.New(tkerr.SignatureRequired, "plan "+p.ID+" has no signature",
				"approve it with `tailkeeper plan sign "+p.ID+"`")
		}
		return plan.Approval{}, err
	}
	if cfg.AllowedSigners == "" {
		return plan.Approval{}, tkerr.New(tkerr.ConfigUnsafe, "gate.allowedSigners is not configured, so no signature can be verified",
			"set gate.allowedSigners to the absolute path of the allowed signers file")
	}
	allowed, err := safefile.Read(cfg.AllowedSigners, safefile.Options{Code: tkerr.ConfigUnsafe})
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
	keygen := signer.Keygen{Path: keygenPath(cfg)}
	var lastErr error
	tried := 0
	for _, s := range signers {
		if !slices.Contains(s.Namespaces, signer.NamespacePlan) {
			continue
		}
		tried++
		verified, err := keygen.Verify(ctx, cfg.AllowedSigners, s.Principal, data, sig)
		if err != nil {
			lastErr = err
			continue
		}
		return plan.Approval{Approver: "signature", Principal: verified.Principal,
			Assurance: verified.Assurance, At: now.UTC()}, nil
	}
	if lastErr != nil {
		return plan.Approval{}, lastErr
	}
	if tried == 0 {
		return plan.Approval{}, tkerr.New(tkerr.ConfigUnsafe, "allowed_signers lists no key for the plan namespace",
			`add a line with namespaces="`+signer.NamespacePlan+`"`)
	}
	return plan.Approval{}, tkerr.New(tkerr.SignatureRequired, "no signature verified", "sign the plan again")
}

// SealedBytes is the canonical plan as it was saved: no approval and no results,
// which is what a signature covers.
func SealedBytes(p plan.Plan) ([]byte, error) {
	q := p
	q.Approval, q.Results = nil, nil
	b, err := plan.Canonical(q)
	if err != nil {
		return nil, tkerr.Wrap(tkerr.PlanInvalid, err, "the plan cannot be encoded as canonical JSON", "make a new plan")
	}
	return b, nil
}

// keygenPath is the ssh-keygen the gate configuration names, or the system one.
func keygenPath(cfg config.Gate) string {
	if cfg.SSHKeygen != "" {
		return cfg.SSHKeygen
	}
	return "/usr/bin/ssh-keygen"
}
