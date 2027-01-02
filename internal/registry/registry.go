// Package registry is the single source of truth for tools (spec §5): metadata,
// input and output types, JSON Schemas, and the function that runs each tool. The
// CLI, the MCP server and the generated documentation are all built from it.
package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/local"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/platform"
	"github.com/abm9111/tailkeeper/internal/privacy"
	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/security"
	"github.com/abm9111/tailkeeper/internal/tkerr"
	"github.com/abm9111/tailkeeper/internal/tripwire"
)

// Tier is a tool's base tier (spec §5).
type Tier string

const (
	TierRead           Tier = "read"
	TierLocal          Tier = "local"
	TierOffline        Tier = "offline"
	TierPrivilegedRead Tier = "privileged_read"
	TierReversible     Tier = "reversible"
	TierEscalation     Tier = "escalation"
	TierIrreversible   Tier = "irreversible"
)

// Stage is the documented release stage of the underlying Tailscale feature.
type Stage string

const (
	StageGA    Stage = "ga"
	StageBeta  Stage = "beta"
	StageAlpha Stage = "alpha"
)

// Credential is the credential class a tool uses (spec §7.1).
type Credential string

const (
	CredRead Credential = "read"
	CredNone Credential = "none"
	// CredOptional is for a read tool that can also run without a credential, for
	// example on two local files. The input type says when, through OfflineInput.
	CredOptional Credential = "optional"
	// CredWrite is the class a plan-gated write runs under: resolved only in the
	// per-plan child, never in the resident process (design §7.1).
	CredWrite Credential = "write"
)

// OptionalScope is an OAuth scope that enables one feature of a tool without being
// needed for the tool to run.
type OptionalScope struct {
	Scope  string `json:"scope"`
	Reason string `json:"reason"` // what the scope enables, in one line
}

// Meta is a tool's declared metadata.
type Meta struct {
	Name       string
	Area       string // CLI group, e.g. "devices"
	Verb       string // CLI command, e.g. "list"
	Summary    string
	Tier       Tier
	Stage      Stage
	PlanGate   string // documented plan gating; "" means all plans
	Credential Credential
	// Plans says the tool belongs to the plan-gated write path: it either builds a
	// plan and returns a PlanReceipt instead of performing the write itself
	// (device_set_tags), or runs an approved plan and returns its result (plan_apply).
	// checkTier requires it of every write tier, so a write tool cannot be registered
	// outside the gate by forgetting it (design §4, §8.5).
	Plans bool
	// CoreOnly keeps a tool out of the reads profile even when its tier would
	// otherwise be in it: plan control belongs to core and full, so the reads
	// profile stays within its byte budget (design §5.4).
	CoreOnly bool
	// Setup says the tool changes this machine's configuration and not the tailnet: it sets
	// up the Touch ID helper. A setup tool is a read tool (it reads the policy with the read
	// credential, and the first write route does not exist yet) that only core and full
	// list, and only where the helper can run (platform.TouchID). checkTier requires Tier
	// read and CoreOnly of it, so it never enters the reads profile or its byte budget.
	Setup  bool
	Scopes []string // minimal OAuth scopes, companions included
	// PartialScopes means each scope reads part of the result (settings fields,
	// key types): a missing one narrows the result instead of failing the tool.
	PartialScopes bool
	// OptionalScopes each enable one feature of the tool and are not needed for it to
	// run: the tool tries the feature and, on scope_missing, leaves it out and says
	// so. They are never read from the granted list (stale for federated identities).
	OptionalScopes []OptionalScope
	// Title is the name a host shows for the tool. Optional, except for OpenWorld tools.
	Title string
	// OpenWorld marks a tool that sends text the caller supplied (a proposed policy,
	// a test) to Tailscale: MCP advertises openWorldHint true for it, and its
	// description says the input leaves the machine.
	OpenWorld bool
	Notes     string // extra facts for the docs, e.g. an unverified scope
	// Operations are the API operations the tool calls, as "METHOD /path" with the
	// path spelled as Tailscale's OpenAPI document spells it (spec §20).
	Operations []string
	// MaxResultChars raises the result size an MCP host keeps for this tool
	// (Claude Code's anthropic/maxResultSizeChars); 0 leaves the default, which
	// list tools raise to 200,000 characters.
	MaxResultChars int
}

// PlanReceipt is what a plan-gated tool returns when it built a plan but did not
// run it (design §8.5). Approval is asynchronous: the owner approves the plan
// with `tailkeeper plan sign` and then applies it with `tailkeeper plan apply`, or
// an agent calls plan_apply.
type PlanReceipt struct {
	Status        string   `json:"status"` // "approval_required"
	PlanID        string   `json:"planId"`
	Digest        string   `json:"digest"`
	Expires       string   `json:"expires"`
	EffectiveTier string   `json:"effective_tier"`
	Summary       string   `json:"summary"`
	ApproveVia    []string `json:"approve_via"`
}

// ApprovalStatus is what the process remembers of the approval of one plan (ruling C5): the
// helper's window is open on the owner's Mac, or the last try that failed. Neither is in the
// plan's files, so plan_status asks the surface for it (Env.ApprovalStatus).
type ApprovalStatus struct {
	// Pending is true while the approval window is open.
	Pending bool
	// LastAttempt is "<code>: <message>" of the last approval of the plan that ended in an
	// error, sanitized and at most 300 characters; empty when none did.
	LastAttempt string
}

// IsWriteTier reports whether t is a plan-gated write tier: reversible, escalation
// or irreversible.
func IsWriteTier(t Tier) bool {
	switch t {
	case TierReversible, TierEscalation, TierIrreversible:
		return true
	}
	return false
}

// Env is everything a tool may use at run time.
type Env struct {
	API      *api.Client // nil when no credential is configured; APIErr says why
	APIErr   error
	Local    *local.Runner // nil when no tailscale CLI was found; LocalErr says why
	LocalErr error
	Config   *config.Loaded
	// Context and Tailnet name the selected configuration context and its tailnet,
	// for a tool that records them in a plan. The surface sets them; neither is
	// ever read from a tool's input.
	Context string
	Tailnet string
	// TouchID says whether this process can run the Touch ID helper. Build sets it where it
	// makes the approval service, so a configuration that names the approver is a write route
	// only where the helper can be started (R3-03).
	TouchID bool
	// Privacy names masked values and keys audit-log digests (spec §7.6); nil
	// when no key was provided, and PrivacyErr then says why if one was malformed.
	Privacy    *privacy.Key
	PrivacyErr error
	Now        func() time.Time
	// RecordObservation writes the audit record of one source a security collection reads,
	// and returns an error when the record is not written. It is required, not best effort:
	// a collection records an attempt before it asks a source and the outcome after, and
	// stops at the first record that fails. nil means the surface keeps no such record, and a
	// collection then refuses to run. The caller, the tool and the call an event belongs to
	// come from the context, which the framework sets (CallOf); an event carries no text of
	// the caller's.
	RecordObservation func(context.Context, security.CollectionEvent) error
	// RecordPack appends required shape-gated pack metadata for the current call.
	RecordPack func(context.Context, PackRecord) error
	// ApplyPlan runs an approved plan; the surface wires it to the executor so that
	// a plan-control tool never imports the application package. nil means this
	// surface cannot apply plans.
	ApplyPlan func(context.Context, string) (plan.Plan, error)
	// ApprovalStatus says what the process's approval service remembers of a plan: its
	// window is open, or its last attempt failed. The second result is false when it
	// knows nothing of the plan. nil means the surface has no approval service.
	ApprovalStatus func(planID string) (ApprovalStatus, bool)
	// SetupWrites starts or polls the setup of the Touch ID approver (ruling C8); the surface
	// wires it to the application so that a setup tool never imports it. nil means this
	// surface cannot set up writes.
	SetupWrites func(context.Context, SetupWritesRequest) (SetupWritesResult, error)
}

// SetupWritesRequest is a setup_writes call as the surface sees it: the tags tailkeeper may
// manage (sorted, unique and valid, unless Check is set), or Check to report on a setup that
// is running or has finished and start nothing.
type SetupWritesRequest struct {
	Tags  []string
	Check bool
}

// SetupWritesResult is how a setup stands: Status is setup_pending while the helper's window
// is open and configured when the helper's keys are pinned. RestartRequired says the MCP
// server lists its tools at start, so the write tools appear after a restart.
type SetupWritesResult struct {
	Status          string
	Tags            []string
	Message         string
	RestartRequired bool
}

// ResultStringMax is the byte cap on one untrusted string in a result. Pseudonym
// filters read what a result still shows after the cap (UntrustedRefs), so the
// cap is applied and read here and nowhere else.
const ResultStringMax = sanitize.DefaultMax

// UntrustedRefs returns the pseudonyms a result shows for the untrusted string s,
// as the registry masks and caps it.
func (e *Env) UntrustedRefs(s string) []string {
	return e.Masker().TextRefs(s, ResultStringMax)
}

// Display rewrites ptr, which a tool owns, into what a result shows: masked
// unless the owner opted in, then escaped and capped. Mask comes before the cap:
// an address cut short by it would no longer parse and would keep its first
// octets. But it does not read all of a long string: only a bounded window of
// it (sanitize.MaskCapped), cut where no address, email or credential shape runs
// across, so that a hostile string of megabytes costs what the window costs and a
// token the window ends in is dropped whole, never shown half-masked. A tool that
// needs the bytes a caller will see (a sort key, say) runs it on a deep copy.
func (e *Env) Display(ptr any) {
	if !e.ShowPersonalData() {
		e.Masker().MaskCapped(ptr, ResultStringMax)
	}
	sanitize.Fields(ptr, ResultStringMax)
}

// PersonalRefs returns the pseudonym a result shows for the personal field
// holding s (a login or a display name), as the registry masks and caps it.
func (e *Env) PersonalRefs(s string) []string {
	return e.Masker().IdentifierRefs(s, ResultStringMax)
}

// RequireAPI returns the API client or the reason it is unavailable.
func (e *Env) RequireAPI() (*api.Client, error) {
	if e.API != nil {
		return e.API, nil
	}
	if e.APIErr != nil {
		return nil, e.APIErr
	}
	return nil, tkerr.New(tkerr.CredentialUnavailable, "no read credential is configured", "run `tailkeeper doctor`")
}

// RequireLocal returns the local runner or the reason it is unavailable.
func (e *Env) RequireLocal() (*local.Runner, error) {
	if e.Local != nil {
		return e.Local, nil
	}
	if e.LocalErr != nil {
		return nil, e.LocalErr
	}
	return nil, tkerr.New(tkerr.LocalBinaryMissing, "no tailscale CLI found", "set local.tailscaleBinary")
}

// ShowPersonalData reports whether the owner opted in to unmasked personal data
// ("personalData": "show"). By default results are masked (spec Appendix C).
func (e *Env) ShowPersonalData() bool {
	return e != nil && e.Config != nil && e.Config.Config.PersonalData == config.PersonalDataShow
}

// Masker masks personal data, naming masked values when a privacy key is loaded.
func (e *Env) Masker() sanitize.Masker {
	if e == nil {
		return sanitize.Masker{}
	}
	return sanitize.NewMasker(e.Privacy)
}

// RequirePrivacy returns the privacy key, or why there is none.
func (e *Env) RequirePrivacy() (*privacy.Key, error) {
	switch {
	case e != nil && e.Privacy != nil:
		return e.Privacy, nil
	case e != nil && e.PrivacyErr != nil:
		return nil, e.PrivacyErr
	}
	return nil, tkerr.New(tkerr.PrivacyKeyUnavailable, "pseudonyms need the privacy key, and none was provided",
		"add "+privacy.EnvKey+" (64 hexadecimal characters) where the read credential is kept; `tailkeeper doctor` checks it")
}

// Clock returns the current time from Env.Now or time.Now.
func (e *Env) Clock() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Tool is a registered tool.
type Tool struct {
	Meta            Meta
	InputType       reflect.Type
	OutputType      reflect.Type
	InputSchema     *jsonschema.Schema
	OutputSchema    *jsonschema.Schema
	UntrustedFields []string // JSON paths of untrusted output fields
	PersonalFields  []string // JSON paths of identifiers masked whole unless personalData is "show"
	PlainFields     []string // JSON paths of untrusted fields kept unmasked (configuration such as routes)
	EmailFields     []string // JSON paths of untrusted fields whose email addresses alone are masked

	resolved *jsonschema.Resolved
	run      func(ctx context.Context, env *Env, in any) (any, error)
}

// Define builds a Tool from its metadata and a typed run function. Personal data
// is masked (unless the owner opted in) and untrusted output fields are sanitized
// in place after every run, so run must return values it owns, never shared or
// cached ones.
func Define[In, Out any](m Meta, run func(ctx context.Context, env *Env, in In) (Out, error)) Tool {
	in, err := jsonschema.For[In](nil)
	if err != nil {
		panic(fmt.Sprintf("tool %s: input schema: %v", m.Name, err))
	}
	out, err := jsonschema.For[Out](nil)
	if err != nil {
		panic(fmt.Sprintf("tool %s: output schema: %v", m.Name, err))
	}
	resolved, err := in.Resolve(nil)
	if err != nil {
		panic(fmt.Sprintf("tool %s: resolve input schema: %v", m.Name, err))
	}
	return Tool{
		Meta:            m,
		InputType:       reflect.TypeFor[In](),
		OutputType:      reflect.TypeFor[Out](),
		InputSchema:     in,
		OutputSchema:    out,
		UntrustedFields: sanitize.UntrustedPaths(reflect.TypeFor[Out]()),
		PersonalFields:  sanitize.PersonalPaths(reflect.TypeFor[Out]()),
		PlainFields:     sanitize.PlainPaths(reflect.TypeFor[Out]()),
		EmailFields:     sanitize.EmailPaths(reflect.TypeFor[Out]()),
		resolved:        resolved,
		run: func(ctx context.Context, env *Env, v any) (any, error) {
			res, err := run(ctx, env, v.(In))
			if err != nil {
				return nil, err
			}
			env.Display(&res)
			b, err := json.Marshal(res)
			if err != nil {
				return nil, tkerr.Wrap(tkerr.Internal, err, "cannot encode "+m.Name+" output", "")
			}
			if err := tripwire.Check(b); err != nil {
				return nil, err
			}
			return res, nil
		},
	}
}

// scrub gives an error what a result gets: an unclassified cause stays hidden
// (tkerr.From), the message and hint are sanitized like untrusted fields, and a
// credential shape in either withholds the whole error.
func scrub(err error, m Meta, env *Env) (clean error) {
	defer func() {
		// An error whose own methods panic (Unwrap, As) must not escape either.
		if recover() != nil {
			clean = tkerr.New(tkerr.Internal, "unexpected internal error in "+m.Name, "report this with `tailkeeper version` output")
		}
	}()
	fe := tkerr.From(err)
	if fe == nil {
		// A typed-nil *tkerr.Error is a non-nil error with nothing in it.
		fe = tkerr.New(tkerr.Internal, "unexpected internal error", "report this with `tailkeeper version` output")
	}
	e := *fe
	if e.Code == tkerr.ScopeMissing && len(m.Scopes) > 0 {
		// docs/design.md §19: name the scope, with companions. A scope that only enables a
		// feature is named apart, so it is not taken for one the tool cannot run without.
		e.Hint = "this tool reads with " + strings.Join(m.Scopes, ", ") + optionalHint(m.OptionalScopes) +
			"; grant the read credential the one it lacks, unless the feature is not on this plan"
	}
	if e.Hint == "" {
		// Every error tells a program what to do about it, whoever raised it.
		e.Hint = tkerr.ProgramHint(e.Code)
	}
	if !env.ShowPersonalData() {
		// Errors quote the API and the local CLI, which can name people and
		// addresses: they are free text like any untrusted field. They are masked
		// without pseudonyms, whatever key is loaded: an error echoes what the
		// caller typed, and a pseudonym beside an echoed guess would confirm it.
		e.Message, e.Hint = sanitize.MaskText(e.Message), sanitize.MaskText(e.Hint)
	}
	e.Message = sanitize.String(e.Message, sanitize.DefaultMax)
	e.Hint = sanitize.String(e.Hint, sanitize.DefaultMax)
	if hit := tripwire.Check([]byte(e.Message + "\n" + e.Hint)); hit != nil {
		return hit
	}
	return &e
}

// optionalHint lists optional scopes with their reasons, for the scope_missing hint.
func optionalHint(opt []OptionalScope) string {
	if len(opt) == 0 {
		return ""
	}
	parts := make([]string, len(opt))
	for i, o := range opt {
		parts[i] = o.Scope + " (" + o.Reason + ")"
	}
	return "; optional scopes, each enabling one feature: " + strings.Join(parts, ", ")
}

// secretNames and secretWords describe output field names that must never appear:
// they carry secrets or bearer capabilities in the Tailscale API (spec Appendix C).
// Tools omit them; this check catches an accidental inclusion. A name matches when,
// lowercased with '_' and '-' removed, it is in secretNames or contains a secretWords
// entry.
var secretNames = map[string]bool{"key": true, "authkey": true, "apikey": true, "inviteurl": true, "authurl": true}

var secretWords = []string{"secret", "token", "password", "credential", "privatekey"}

func secretName(name string) bool {
	n := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
	if secretNames[n] {
		return true
	}
	for _, w := range secretWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)+$`)

var operationRE = regexp.MustCompile(`^(GET|POST) /[A-Za-z0-9/{}._-]+$`)

// Registry holds tools by name.
type Registry struct {
	tools map[string]Tool
	verbs map[string]string // "area verb" -> name
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{tools: map[string]Tool{}, verbs: map[string]string{}}
}

// Add validates a tool's metadata and registers it.
func (r *Registry) Add(t Tool) error {
	m := t.Meta
	switch {
	case t.run == nil:
		return fmt.Errorf("tool %q was not built with registry.Define", m.Name)
	case !nameRE.MatchString(m.Name):
		return fmt.Errorf("tool name %q must be area_verb in lower snake case", m.Name)
	case m.Area == "" || m.Verb == "" || m.Summary == "":
		return fmt.Errorf("tool %s: area, verb and summary are required", m.Name)
	case r.tools[m.Name].Meta.Name != "":
		return fmt.Errorf("tool %s registered twice", m.Name)
	case r.verbs[m.Area+" "+m.Verb] != "":
		return fmt.Errorf("tool %s: CLI command %q %q already used by %s", m.Name, m.Area, m.Verb, r.verbs[m.Area+" "+m.Verb])
	}
	if err := checkText(m); err != nil {
		return err
	}
	switch m.Stage {
	case StageGA, StageBeta, StageAlpha:
	default:
		return fmt.Errorf("tool %s: stage %q is not ga, beta or alpha", m.Name, m.Stage)
	}
	if err := checkTier(m); err != nil {
		return err
	}
	if (m.OpenWorld || len(m.OptionalScopes) > 0) && m.Tier != TierRead {
		return fmt.Errorf("tool %s: only API tools can be open-world or have optional scopes (only read tools use scopes)", m.Name)
	}
	if err := checkOptionalScopes(m); err != nil {
		return err
	}
	for _, op := range m.Operations {
		if !operationRE.MatchString(op) {
			return fmt.Errorf("tool %s: operation %q must be GET or POST and a path", m.Name, op)
		}
		if m.Tier != TierRead && !IsWriteTier(m.Tier) {
			return fmt.Errorf("tool %s: only API tools call operations", m.Name)
		}
	}
	if t.OutputType.Kind() != reflect.Struct {
		return fmt.Errorf("tool %s: output must be a struct", m.Name)
	}
	if bad := secretField(t.OutputType, map[reflect.Type]bool{}); bad != "" {
		return fmt.Errorf("tool %s: output field %q looks like a secret; tools must omit it", m.Name, bad)
	}
	r.tools[m.Name] = t
	r.verbs[m.Area+" "+m.Verb] = m.Name
	return nil
}

// checkTier refuses a tier whose credential, scopes or operations do not match
// what it means. A write tier is accepted only with the write credential, a plan
// receipt and the operations the child may send (design §5.3, §7.1, §9).
func checkTier(m Meta) error {
	if err := checkSetup(m); err != nil {
		return err
	}
	switch m.Tier {
	case TierRead:
		if (m.Credential != CredRead && m.Credential != CredOptional) || len(m.Scopes) == 0 {
			return fmt.Errorf("tool %s: read tools use the read credential (or an optional one) and declare scopes", m.Name)
		}
	case TierLocal, TierOffline:
		if m.Credential != CredNone || len(m.Scopes) != 0 {
			return fmt.Errorf("tool %s: local and offline tools use no credential", m.Name)
		}
	case TierPrivilegedRead:
		// A privileged read changes nothing but needs a write-level scope; its
		// approval path is not part of this slice.
		return fmt.Errorf("tool %s: tier %q needs the approval gate (milestone M2)", m.Name, m.Tier)
	case TierReversible, TierEscalation, TierIrreversible:
		if m.Credential != CredWrite || !m.Plans || len(m.Operations) == 0 {
			return fmt.Errorf("tool %s: a write tier needs the write credential, plans and at least one operation", m.Name)
		}
	default:
		return fmt.Errorf("tool %s: unknown tier %q", m.Name, m.Tier)
	}
	return nil
}

// checkSetup refuses a setup tool that is not a read tool of the core and full profiles: one
// of another tier, or one the reads profile could list, would spend its byte budget or take
// the write credential.
func checkSetup(m Meta) error {
	if m.Setup && (m.Tier != TierRead || !m.CoreOnly) {
		return fmt.Errorf("tool %s: a setup tool is a read tool of the core and full profiles, so it takes tier read and CoreOnly", m.Name)
	}
	return nil
}

// maxTitle and maxReason bound the text a host shows and a hint repeats.
const (
	maxTitle  = 80
	maxReason = 200
)

var scopeRE = regexp.MustCompile(`^[A-Za-z0-9_:.-]+$`)

// checkKey refuses a space or tab in the area or the verb. Add joins them with a space
// into the CLI key, so a space in either could make two commands share a key ("a b" +
// "c" and "a" + "b c"). The registry is static, so this guards a tool added later. A
// tool's Name is not tied to area_verb on purpose: tailkeeper_info is the self area's
// info command.
func checkKey(m Meta) error {
	if strings.ContainsAny(m.Area+m.Verb, " \t") {
		return fmt.Errorf("tool %s: area %q and verb %q must hold no space or tab", m.Name, m.Area, m.Verb)
	}
	return nil
}

// checkText refuses a line break in the text that docs/tools.md writes verbatim
// as a heading and a list item, and an open-world tool without a title. It also
// checks that the area and verb make an unambiguous CLI key (checkKey).
func checkText(m Meta) error {
	if err := checkKey(m); err != nil {
		return err
	}
	for _, f := range []struct{ name, v string }{{"summary", m.Summary}, {"notes", m.Notes}, {"title", m.Title}} {
		if strings.ContainsAny(f.v, "\r\n") {
			return fmt.Errorf("tool %s: %s must be one line", m.Name, f.name)
		}
	}
	if utf8.RuneCountInString(m.Title) > maxTitle {
		return fmt.Errorf("tool %s: title is longer than %d characters", m.Name, maxTitle)
	}
	if m.OpenWorld && m.Title == "" {
		return fmt.Errorf("tool %s: an open-world tool needs a title", m.Name)
	}
	return nil
}

// checkOptionalScopes refuses an optional scope that is empty, repeated, also
// required, or without a one-line reason.
func checkOptionalScopes(m Meta) error {
	seen := map[string]bool{}
	for _, o := range m.OptionalScopes {
		switch {
		case !scopeRE.MatchString(o.Scope):
			return fmt.Errorf("tool %s: an optional scope needs a scope name of letters, digits, '_', ':', '.' or '-'", m.Name)
		case o.Reason == "":
			return fmt.Errorf("tool %s: optional scope %s needs a reason", m.Name, o.Scope)
		case strings.ContainsAny(o.Reason, "\r\n"):
			return fmt.Errorf("tool %s: optional scope %s: the reason must be one line", m.Name, o.Scope)
		case utf8.RuneCountInString(o.Reason) > maxReason:
			return fmt.Errorf("tool %s: optional scope %s: the reason is longer than %d characters", m.Name, o.Scope, maxReason)
		case slices.Contains(m.Scopes, o.Scope):
			return fmt.Errorf("tool %s: optional scope %s is also required", m.Name, o.Scope)
		case seen[o.Scope]:
			return fmt.Errorf("tool %s: optional scope %s is listed twice", m.Name, o.Scope)
		}
		seen[o.Scope] = true
	}
	return nil
}

func secretField(t reflect.Type, seen map[reflect.Type]bool) string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return ""
	}
	seen[t] = true
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "" {
			name = f.Name
		}
		if secretName(name) {
			return name
		}
		if bad := secretField(f.Type, seen); bad != "" {
			return name + "." + bad
		}
	}
	return ""
}

// MustAdd is Add that panics, for static registration at startup.
func (r *Registry) MustAdd(tools ...Tool) {
	for _, t := range tools {
		if err := r.Add(t); err != nil {
			panic(err)
		}
	}
}

// Get returns a tool by name.
func (r *Registry) Get(name string) (Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}

// ByCommand returns the tool for a CLI area and verb.
func (r *Registry) ByCommand(area, verb string) (Tool, bool) {
	name, ok := r.verbs[area+" "+verb]
	if !ok {
		return Tool{}, false
	}
	return r.tools[name], true
}

// All returns every tool sorted by area then verb.
func (r *Registry) All() []Tool {
	out := make([]Tool, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Meta.Area != out[j].Meta.Area {
			return out[i].Meta.Area < out[j].Meta.Area
		}
		return out[i].Meta.Verb < out[j].Meta.Verb
	})
	return out
}

// Profile returns the tools an MCP profile advertises (spec §5.4), assuming a
// write credential is configured. Profiles are a context-budget control on stdio,
// not a security boundary.
func (r *Registry) Profile(profile string, enableAlpha bool) ([]Tool, error) {
	return r.ProfileWith(profile, enableAlpha, true)
}

// Areas returns every distinct tool area registered, sorted.
func (r *Registry) Areas() []string {
	set := map[string]bool{}
	for _, t := range r.tools {
		set[t.Meta.Area] = true
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// ProfileWith returns the tools a profile advertises. writeEnabled says whether
// the selected context has a write credential: without one, write tools are
// hidden from MCP (design §7.1). The CLI keeps them and answers
// credential_class_disabled when one runs.
func (r *Registry) ProfileWith(profile string, enableAlpha, writeEnabled bool) ([]Tool, error) {
	return r.ProfileFiltered(profile, enableAlpha, writeEnabled, nil)
}

// ProfileFiltered returns the tools a profile advertises restricted strictly to
// the named areas when areas is non-empty. It validates every requested area
// against the registered areas and rejects empty or duplicate names.
func (r *Registry) ProfileFiltered(profile string, enableAlpha, writeEnabled bool, areas []string) ([]Tool, error) {
	switch profile {
	case "", "reads", "core", "full":
	default:
		return nil, tkerr.New(tkerr.Usage, "profile must be reads, core or full", "")
	}
	var allowed map[string]bool
	if len(areas) > 0 {
		known := r.Areas()
		knownSet := make(map[string]bool, len(known))
		for _, k := range known {
			knownSet[k] = true
		}
		allowed = make(map[string]bool, len(areas))
		for _, a := range areas {
			if a == "" {
				return nil, tkerr.New(tkerr.Usage, fmt.Sprintf("area must not be empty; valid areas: %s", strings.Join(known, ", ")), "check --areas or mcp.areas")
			}
			if !knownSet[a] {
				return nil, tkerr.New(tkerr.Usage, fmt.Sprintf("unknown area %q; valid areas: %s", a, strings.Join(known, ", ")), "check --areas or mcp.areas")
			}
			if allowed[a] {
				return nil, tkerr.New(tkerr.Usage, fmt.Sprintf("area %q is listed more than once", a), "check --areas or mcp.areas")
			}
			allowed[a] = true
		}
	}
	var out []Tool
	for _, t := range r.All() {
		if advertised(t, profile, enableAlpha, writeEnabled) && (allowed == nil || allowed[t.Meta.Area]) {
			out = append(out, t)
		}
	}
	return out, nil
}

// onThisPlatform reports whether the tool can run here at all. Plans need private files
// and ssh-keygen, which this slice does not support everywhere: on such a platform no write
// tool and no plan-control tool is advertised, whatever the profile and the credential
// configuration say. A setup tool needs the Touch ID helper, which only macOS has.
func onThisPlatform(m Meta) bool {
	if m.Setup && !platform.TouchID {
		return false
	}
	return platform.Plans || (!IsWriteTier(m.Tier) && !m.CoreOnly)
}

// advertised reports whether a profile on this platform advertises t. A setup tool is
// advertised on a Mac whether or not a write route exists yet: setup is what makes the
// first one.
func advertised(t Tool, profile string, enableAlpha, writeEnabled bool) bool {
	if t.Meta.Stage == StageAlpha && !enableAlpha {
		return false
	}
	if !onThisPlatform(t.Meta) {
		return false
	}
	write := IsWriteTier(t.Meta.Tier)
	if write && !writeEnabled {
		return false
	}
	if profile == "" || profile == "reads" {
		return !write && !t.Meta.CoreOnly &&
			(t.Meta.Tier == TierRead || t.Meta.Tier == TierLocal || t.Meta.Tier == TierOffline)
	}
	return true
}

// ReadScopes returns the union of scopes of all read tools, sorted.
func (r *Registry) ReadScopes() []string {
	set := map[string]bool{}
	for _, t := range r.tools {
		if t.Meta.Tier == TierRead {
			for _, s := range t.Meta.Scopes {
				set[s] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
