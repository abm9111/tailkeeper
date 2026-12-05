package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/platform"
	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// plan runs the plan-control commands a person uses: show, sign, verify, apply
// and status. Approval is asynchronous (design §8.5): sign writes the signature
// file, and apply or the MCP plan_apply tool runs it.
func (r *Runner) plan(ctx context.Context, g globals, args []string) int {
	if len(args) == 0 {
		return r.fail(tkerr.New(tkerr.Usage, "plan needs a command: show, sign, verify, apply, status or prune", "run `tailkeeper plan --help`"), g.json)
	}
	switch args[0] {
	case "-h", "--help", "help":
		return r.print(g.json, planCommandNames, r.planUsage)
	}
	if !platform.Plans {
		return r.fail(tkerr.New(tkerr.FeatureUnavailable, platform.PlansReason, "use the Tailscale admin console for this change"), g.json)
	}
	switch args[0] {
	case "show":
		return r.planShow(ctx, g, args[1:])
	case "sign":
		return r.planSign(ctx, g, args[1:])
	case "verify":
		return r.planVerify(ctx, g, args[1:])
	case "apply":
		return r.planApply(ctx, g, args[1:])
	case "status":
		return r.planStatus(ctx, g, args[1:])
	case "prune":
		return r.planPrune(ctx, g, args[1:])
	}
	return r.fail(tkerr.New(tkerr.Usage, fmt.Sprintf("unknown plan command %q", args[0]), "run `tailkeeper plan --help`"), g.json)
}

// planCommandNames are the plan commands, in the order the help lists them.
var planCommandNames = []string{"show", "sign", "verify", "apply", "status", "prune"}

// planUsage writes what the plan commands are for. It goes to standard output for
// a help request, as every other help form does.
func (r *Runner) planUsage(w io.Writer) error {
	_, err := fmt.Fprint(w, `tailkeeper plan <command> [flags] [plan ID]

Commands:
  show     render a sealed plan as the approver reads it
  sign     read the plan on the terminal, and sign the plan file with --key
  verify   verify the signature beside a plan against allowed_signers
  apply    run an approved plan after re-checking the gate
  status   report a plan's state: pending, applied, failed, outcome_unknown, denied, used or expired
  prune    remove plans that expired before --older-than (default 24h)

`+planPruneUsage)
	return err
}

// planPruneUsage is the line help prints for prune's flag.
const planPruneUsage = "prune flags: --older-than DURATION (default 24h), --json\n"

// planApp loads configuration without a read credential: the plan commands work
// on files, and the child of apply resolves its own write credential.
func (r *Runner) planApp(ctx context.Context, contextName string) (*app.App, error) {
	if r.BuildNoCredential == nil {
		return nil, tkerr.New(tkerr.Internal, "the plan command has no configured application builder", "")
	}
	return r.BuildNoCredential(ctx, contextName)
}

// planFlags parses the flags every plan command shares and returns the plan ID.
func (r *Runner) planFlags(g globals, name string, args []string, extra func(*flags)) (globals, *flags, []string, int, bool) {
	fs := newFlags("tailkeeper plan " + name)
	jsonOut := fs.Bool("json", g.json, "print JSON instead of text")
	if extra != nil {
		extra(fs)
	}
	var positional []string
	if code, done := r.parse("plan "+name, func() bool { return *jsonOut || jsonRequested(args) }, r.usageOf(fs), func() (err error) {
		positional, err = parseInterspersed(fs.FlagSet, args)
		return err
	}); done {
		return g, fs, nil, code, true
	}
	g.json = *jsonOut
	if len(positional) != 1 {
		return g, fs, nil, r.fail(tkerr.New(tkerr.Usage, "plan "+name+" takes one plan ID", "see `tailkeeper plan "+name+" --help`"), g.json), true
	}
	return g, fs, positional, 0, false
}

// planView is the sanitized plan a person or a program reads. It never carries
// the step's argument blob, only the values the approver must see: the device and
// the tags before and after.
type planView struct {
	PlanID       string     `json:"planId"`
	Context      string     `json:"context"`
	TailnetID    string     `json:"tailnetId"`
	Requester    string     `json:"requester"`
	Created      string     `json:"created"`
	Expires      string     `json:"expires"`
	Tier         string     `json:"effectiveTier"`
	Flags        []string   `json:"flags"`
	RequiresSign bool       `json:"requiresSignature"`
	Summary      string     `json:"summary"`
	Digest       string     `json:"digest"`
	Signature    string     `json:"signature"`
	Steps        []stepView `json:"steps"`
	ApproveVia   []string   `json:"approveVia,omitempty"`
}

type stepView struct {
	Tool         string   `json:"tool"`
	Tier         string   `json:"tier"`
	Credential   string   `json:"credential"`
	Effects      []string `json:"effects"`
	Scopes       []string `json:"scopes"`
	Device       string   `json:"device"`
	CurrentTags  []string `json:"currentTags"`
	NewTags      []string `json:"newTags"`
	Precondition string   `json:"precondition"`
	Operations   []string `json:"operations"`
	Summary      string   `json:"summary"`
	Undo         string   `json:"undo"`
}

// planViews renders what an approver reads. showPersonal says whether the
// configuration allows the whole tailnet ID; otherwise it is masked as doctor
// masks it.
func planViews(p plan.Plan, signature string, showPersonal bool) planView {
	tailnet := p.TailnetID
	if !showPersonal {
		tailnet = sanitize.MaskID(p.TailnetID)
	}
	// An MCP client's name is the client's own claim (design §8.6): the plan view
	// says so rather than presenting it as an identity.
	requester := p.Requester.Kind + "/" + p.Requester.Client
	if p.Requester.Kind == "mcp" && !p.Requester.Verified {
		requester += " (unverified)"
	}
	v := planView{
		PlanID: p.ID, Context: sanitize.String(p.Context, sanitize.DefaultMax),
		TailnetID:    sanitize.String(tailnet, sanitize.DefaultMax),
		Requester:    sanitize.String(requester, sanitize.DefaultMax),
		Created:      p.Created.UTC().Format(time.RFC3339),
		Expires:      p.Expires.UTC().Format(time.RFC3339),
		Tier:         sanitize.String(p.EffectiveTier, sanitize.DefaultMax),
		RequiresSign: p.RequiresSignature,
		Digest:       sanitize.String(p.Digest, sanitize.DefaultMax), Signature: signature,
	}
	for _, f := range p.Flags {
		v.Flags = append(v.Flags, sanitize.String(f, sanitize.DefaultMax))
	}
	for _, s := range p.Steps {
		sv := stepView{Tool: sanitize.String(s.Tool, sanitize.DefaultMax),
			Tier:         sanitize.String(s.Tier, sanitize.DefaultMax),
			Credential:   sanitize.String(s.Credential, sanitize.DefaultMax),
			Summary:      sanitize.Text(s.Summary, sanitize.DefaultMax),
			Precondition: sanitize.String(s.Precondition.Kind+" "+s.Precondition.Value, sanitize.DefaultMax),
			Undo:         sanitize.String(s.Undo, sanitize.DefaultMax)}
		sv.Device, sv.NewTags = tagArguments(s.Args)
		sv.CurrentTags = preImageTags(s.PreImage)
		for _, e := range s.Effects {
			sv.Effects = append(sv.Effects, sanitize.String(e, sanitize.DefaultMax))
		}
		for _, scope := range s.Scopes {
			sv.Scopes = append(sv.Scopes, sanitize.String(scope, sanitize.DefaultMax))
		}
		for _, o := range s.Operations {
			sv.Operations = append(sv.Operations, sanitize.String(o, sanitize.DefaultMax))
		}
		v.Steps = append(v.Steps, sv)
		if v.Summary == "" {
			v.Summary = sv.Summary
		}
	}
	if signature != "verified" {
		v.ApproveVia = []string{"tailkeeper plan sign " + p.ID, "tailkeeper plan apply " + p.ID}
	}
	return v
}

// tagArguments reads the device and the desired tags from a step's canonical
// arguments; an argument blob of another shape leaves both empty.
func tagArguments(raw []byte) (string, []string) {
	var in struct {
		Device string   `json:"device"`
		Tags   []string `json:"tags"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", nil
	}
	out := make([]string, 0, len(in.Tags))
	for _, tag := range in.Tags {
		out = append(out, sanitize.String(tag, sanitize.DefaultMax))
	}
	return sanitize.String(in.Device, sanitize.DefaultMax), out
}

// preImageTags reads the tags before the change. A pre-image of another shape is
// shown as its canonical text, never dropped.
func preImageTags(raw []byte) []string {
	var tags []string
	if err := json.Unmarshal(raw, &tags); err != nil {
		return []string{sanitize.String(string(raw), sanitize.DefaultMax)}
	}
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		out = append(out, sanitize.String(tag, sanitize.DefaultMax))
	}
	return out
}

func writePlanText(w io.Writer, v planView) error {
	var b strings.Builder
	fmt.Fprintf(&b, "plan %s\ndigest %s\ncontext %s (tailnet %s)\nrequester %s\ncreated %s\nexpires %s\n",
		v.PlanID, v.Digest, v.Context, v.TailnetID, v.Requester, v.Created, v.Expires)
	fmt.Fprintf(&b, "tier %s\nflags %s\nrequires signature %t\nsummary %s\nsignature %s\n",
		v.Tier, joinOrNone(v.Flags), v.RequiresSign, v.Summary, v.Signature)
	for i, s := range v.Steps {
		fmt.Fprintf(&b, "step %d: %s (%s), credential %s\n  effects %s\n  scopes %s\n  device %s\n  tags %s -> %s\n  precondition %s\n  operations %s\n  summary %s\n  undo %s\n",
			i+1, s.Tool, s.Tier, s.Credential, joinOrNone(s.Effects), joinOrNone(s.Scopes), s.Device,
			jsonList(s.CurrentTags), jsonList(s.NewTags), s.Precondition, joinOrNone(s.Operations), s.Summary, s.Undo)
	}
	if len(v.ApproveVia) > 0 {
		fmt.Fprintf(&b, "approve with:\n  %s\n", strings.Join(v.ApproveVia, "\n  "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// jsonList renders a tag list the way the plan's pre-image holds it, so the person
// comparing the two sees the same text the digest covers.
func jsonList(tags []string) string {
	if tags == nil {
		return "[]"
	}
	b, err := json.Marshal(tags)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func (r *Runner) loadPlan(ctx context.Context, contextName, id string, asJSON bool) (*app.App, plan.Store, plan.Plan, int, bool) {
	a, err := r.planApp(ctx, contextName)
	if err != nil {
		return nil, plan.Store{}, plan.Plan{}, r.fail(err, asJSON), true
	}
	st, err := a.PlanStore()
	if err != nil {
		return nil, plan.Store{}, plan.Plan{}, r.fail(err, asJSON), true
	}
	p, err := st.Load(id)
	if err != nil {
		return nil, plan.Store{}, plan.Plan{}, r.fail(err, asJSON), true
	}
	return a, st, p, 0, false
}

func (r *Runner) planShow(ctx context.Context, g globals, args []string) int {
	g, _, ids, code, done := r.planFlags(g, "show", args, nil)
	if done {
		return code
	}
	a, st, p, code, failed := r.loadPlan(ctx, g.context, ids[0], g.json)
	if failed {
		return code
	}
	return r.print(g.json, planViews(p, signatureState(st, p.ID), showPersonal(a)), func(w io.Writer) error {
		return writePlanText(w, planViews(p, signatureState(st, p.ID), showPersonal(a)))
	})
}

// signatureState is what plan show may say about the signature beside a plan: the
// show command does not verify it, so a file it finds is present but unverified.
func signatureState(st plan.Store, id string) string {
	switch {
	case !platform.Plans:
		return "unsupported on this platform"
	case signaturePresent(st, id):
		return "file present (not verified)"
	}
	return "no signature file"
}

// showPersonal says whether the loaded configuration shows personal data whole.
func showPersonal(a *app.App) bool {
	return a != nil && a.Loaded != nil && a.Loaded.Config.PersonalData == config.PersonalDataShow
}

// signaturePresent reports whether a signature file exists beside the plan.
func signaturePresent(st plan.Store, id string) bool {
	_, err := os.Lstat(st.SignedPath(id)) //nolint:gosec // G703: SignedPath returns "" unless id is 12 lowercase hex digits
	return err == nil
}

func (r *Runner) planSign(ctx context.Context, g globals, args []string) int {
	var key string
	g, _, ids, code, done := r.planFlags(g, "sign", args, func(fs *flags) {
		fs.StringVar(&key, "key", "", "private key to sign the plan with")
	})
	if done {
		return code
	}
	if key == "" {
		return r.fail(tkerr.New(tkerr.Usage, "plan sign needs --key", "the path of an SSH private key"), g.json)
	}
	a, st, p, code, failed := r.loadPlan(ctx, g.context, ids[0], g.json)
	if failed {
		return code
	}
	// The whole plan and the prompt go to the same terminal, so the person reads
	// what they approve in the place they answer. An agent can run sign, but it
	// cannot open that terminal.
	v := planViews(p, signatureState(st, p.ID), showPersonal(a))
	answer, err := r.confirmPlan("type the plan id to sign: ", func(w io.Writer) error { return writePlanText(w, v) })
	if err != nil {
		return r.fail(err, g.json)
	}
	if strings.TrimSpace(answer) != p.ID {
		return r.fail(tkerr.New(tkerr.ApprovalDenied, "the plan ID did not match, so nothing was signed",
			"run `tailkeeper plan show "+p.ID+"` and type the ID it names"), g.json)
	}
	data, err := executor.SealedBytes(p)
	if err != nil {
		return r.fail(err, g.json)
	}
	keygen := signer.Keygen{Path: signer.Path(a.Loaded.Config.Gate.SSHKeygen)}
	sig, err := keygen.Sign(ctx, key, data)
	if err != nil {
		return r.fail(err, g.json)
	}
	if err := st.SaveSignature(p.ID, sig); err != nil {
		return r.fail(err, g.json)
	}
	v.Signature = "verified"
	v.ApproveVia = nil
	return r.print(g.json, v, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "signed plan %s\n", p.ID)
		return err
	})
}

// confirmPlan renders the plan and reads one line from a person on the controlling
// terminal, never from standard input: a pipe from an agent cannot answer for the
// owner. The plan is written to the same terminal the prompt is, so what the person
// answers to is in front of them. With no Ask seam a nil Stdin means this is not a
// person's session at all.
func (r *Runner) confirmPlan(prompt string, render func(io.Writer) error) (string, error) {
	if r.Ask != nil {
		if err := render(r.Stdout); err != nil {
			return "", tkerr.Wrap(tkerr.Internal, err, "cannot write the plan", "")
		}
		return r.Ask(prompt)
	}
	if r.Stdin == nil {
		return "", terminalRefusal()
	}
	open := openControllingTerminal
	if r.OpenTerminal != nil {
		open = r.OpenTerminal
	}
	tty, err := open()
	if err != nil {
		return "", terminalRefusal()
	}
	defer func() { _ = tty.Close() }()
	if err := render(tty); err != nil {
		return "", tkerr.Wrap(tkerr.Internal, err, "cannot write the plan", "")
	}
	if _, err := io.WriteString(tty, prompt); err != nil {
		return "", tkerr.Wrap(tkerr.Internal, err, "cannot write the prompt", "")
	}
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", tkerr.Wrap(tkerr.Internal, err, "cannot read the answer", "")
	}
	return strings.TrimSpace(line), nil
}

func terminalRefusal() error {
	return tkerr.New(tkerr.ApprovalDenied, "signing a plan needs a terminal, and this session has none",
		"run `tailkeeper plan sign` in a terminal, where you can read the plan and type its ID")
}

// terminalReader reports whether rd is a terminal, by asking the kernel rather
// than trusting a character-device mode bit.
func terminalReader(rd io.Reader) bool {
	f, ok := rd.(*os.File)
	if !ok {
		return false
	}
	return realTerminal(f)
}

func (r *Runner) planVerify(ctx context.Context, g globals, args []string) int {
	g, _, ids, code, done := r.planFlags(g, "verify", args, nil)
	if done {
		return code
	}
	a, st, p, code, failed := r.loadPlan(ctx, g.context, ids[0], g.json)
	if failed {
		return code
	}
	approval, err := executor.VerifySignature(ctx, st, a.Loaded.Config.Gate, p, r.now())
	if err != nil {
		return r.fail(err, g.json)
	}
	out := map[string]any{"planId": p.ID, "valid": true, "principal": approval.Principal, "assurance": approval.Assurance}
	return r.print(g.json, out, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "signature valid: %s (%s assurance)\n", sanitize.String(approval.Principal, sanitize.DefaultMax), approval.Assurance)
		return err
	})
}

func (r *Runner) planApply(ctx context.Context, g globals, args []string) int {
	g, _, ids, code, done := r.planFlags(g, "apply", args, nil)
	if done {
		return code
	}
	a, st, p, code, failed := r.loadPlan(ctx, g.context, ids[0], g.json)
	if failed {
		return code
	}
	p, applyErr := executor.ApplyWith(ctx, a, st, p.ID, r.Spawn)
	if applyErr != nil {
		// A result was persisted even when an error is joined (the result line or the
		// result file could not be written): print it before the error, so the person
		// sees whether the change landed.
		r.resultLine(p)
		return r.fail(executor.WithResults(applyErr, p), g.json)
	}
	if err := executor.OutcomeError(p); err != nil {
		r.resultLine(p)
		return r.fail(err, g.json)
	}
	status := plan.AppliedStatus(p)
	out := map[string]any{"planId": p.ID, "status": status, "results": p.Results}
	return r.print(g.json, out, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "plan %s: %s\n", p.ID, status)
		return err
	})
}

// resultLine prints the plan's last result on standard error when the command is
// about to fail, so a failure after the write still shows what the child reported.
func (r *Runner) resultLine(p plan.Plan) {
	if len(p.Results) == 0 {
		return
	}
	last := p.Results[len(p.Results)-1]
	line := "plan " + p.ID + ": " + plan.AppliedStatus(p)
	if detail := sanitize.String(strings.TrimSpace(last.Detail), sanitize.DefaultMax); detail != "" {
		line += " (" + detail + ")"
	}
	r.warn(line)
}

func (r *Runner) planStatus(ctx context.Context, g globals, args []string) int {
	g, _, ids, code, done := r.planFlags(g, "status", args, nil)
	if done {
		return code
	}
	a, err := r.planApp(ctx, g.context)
	if err != nil {
		return r.fail(err, g.json)
	}
	st, err := a.PlanStore()
	if err != nil {
		return r.fail(err, g.json)
	}
	id := ids[0]
	state, err := st.State(id)
	if err != nil {
		return r.fail(err, g.json)
	}
	out := map[string]string{"planId": id, "status": state.Status}
	return r.print(g.json, out, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "plan %s: %s\n", id, state.Status)
		return err
	})
}

// planPrune removes the plans that expired before --older-than, with the files
// written beside them. It is a command-line command only: an agent may make and
// apply plans, but clearing the owner's plans is the owner's.
func (r *Runner) planPrune(ctx context.Context, g globals, args []string) int {
	window := 24 * time.Hour
	fs := newFlags("tailkeeper plan prune")
	jsonOut := fs.Bool("json", g.json, "print JSON instead of text")
	fs.DurationVar(&window, "older-than", window, "remove plans that expired longer ago than this")
	var positional []string
	if code, done := r.parse("plan prune", func() bool { return *jsonOut || jsonRequested(args) }, r.usageOf(fs), func() (err error) {
		positional, err = parseInterspersed(fs.FlagSet, args)
		return err
	}); done {
		return code
	}
	g.json = *jsonOut
	if len(positional) != 0 {
		return r.fail(tkerr.New(tkerr.Usage, "plan prune takes no plan ID", "run `tailkeeper plan prune --help`"), g.json)
	}
	if window < 0 {
		return r.fail(tkerr.New(tkerr.Usage, "--older-than cannot be negative", "give a duration such as 24h"), g.json)
	}
	a, err := r.planApp(ctx, g.context)
	if err != nil {
		return r.fail(err, g.json)
	}
	st, err := a.PlanStore()
	if err != nil {
		return r.fail(err, g.json)
	}
	res, err := st.Prune(r.now().Add(-window))
	if err != nil {
		return r.fail(err, g.json)
	}
	out := map[string]any{"removed": res.Plans}
	return r.print(g.json, out, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "removed %d plan(s) that expired more than %s ago\n", res.Plans, window)
		return err
	})
}

// execPlan is the hidden child command. It refuses a direct call: only the
// executor's wrapper sets TAILKEEPER_REEXEC and gives it a pipe, never a terminal.
func (r *Runner) execPlan(ctx context.Context, g globals, args []string) int {
	getenv := r.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if len(args) != 1 {
		return r.fail(tkerr.New(tkerr.Usage, "__exec-plan takes one plan ID", "this command is internal"), g.json)
	}
	isTTY := terminalReader
	if r.IsTTY != nil {
		isTTY = r.IsTTY
	}
	if getenv(creds.EnvReexec) != "1" || isTTY(r.Stdin) {
		return r.fail(tkerr.New(tkerr.Usage, "__exec-plan is internal and refuses a direct call", "run `tailkeeper plan apply`"), g.json)
	}
	a, err := r.planApp(ctx, g.context)
	if err != nil {
		return r.fail(err, g.json)
	}
	st, err := a.PlanStore()
	if err != nil {
		return r.fail(err, g.json)
	}
	result := executor.RunChildWith(ctx, a.Loaded, st, args[0], getenv, r.API)
	if err := writeJSONLine(r.Stdout, result); err != nil {
		return r.fail(tkerr.Wrap(tkerr.Internal, err, "cannot print the child result", ""), g.json)
	}
	return 0
}
