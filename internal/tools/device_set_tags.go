package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/platform"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// planTTL is how long a plan may be approved and applied (design §9.1).
const planTTL = 24 * time.Hour

// DeviceSetTagsInput asks for one device's tag set to be replaced. Device is a
// node ID: the child's write guard allows exactly that device's tag operation.
type DeviceSetTagsInput struct {
	Device string   `json:"device" jsonschema:"node ID of the device whose tags are replaced"`
	Tags   []string `json:"tags" jsonschema:"the complete tag set, each tag:name in lowercase"`
}

// Check refuses a request that cannot make a valid plan, before anything is sent.
func (in DeviceSetTagsInput) Check() error {
	if !nodeIDRE.MatchString(in.Device) {
		return validationf("device must be a node ID")
	}
	_, err := normalizeTags(in.Tags)
	return err
}

// normalizeTags is cleanTags and the limit of a plan: at most plan.MaxTags tags.
func normalizeTags(tags []string) ([]string, error) {
	out, err := cleanTags(tags)
	if err != nil {
		return nil, err
	}
	if len(out) > plan.MaxTags {
		return nil, validationf(fmt.Sprintf("a device may carry at most %d tags", plan.MaxTags))
	}
	return out, nil
}

// cleanTags sorts and dedupes tags, and refuses one of the wrong shape or one longer than
// the helper's parser accepts (plan.MaxTagName). It sets no limit on how many there are:
// a plan and a setup each have their own.
func cleanTags(tags []string) ([]string, error) {
	// The command line's --tags takes a comma-separated list as well as being
	// repeatable; no valid tag holds a comma or a space.
	var out []string
	for _, tag := range tags {
		for _, part := range strings.Split(tag, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	for _, tag := range out {
		if !plan.ValidTag(tag) {
			return nil, validationf("tags must look like tag:name, in lowercase")
		}
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

// tagProjection is the precondition's hash: SHA-256 of the canonical sorted tag
// list (design §9.2).
func tagProjection(tags []string) (string, error) {
	canonical, err := plan.Canonical(tags)
	if err != nil {
		return "", tkerr.Wrap(tkerr.Internal, err, "cannot encode the tag list", "")
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// deviceForPlan is the part of the device read the planner needs.
type deviceForPlan struct {
	NodeID string   `json:"nodeId"`
	User   string   `json:"user"`
	Tags   []string `json:"tags"`
}

// readDeviceForPlan reads one device with the resident read credential.
func readDeviceForPlan(ctx context.Context, env *registry.Env, id string) (deviceForPlan, error) {
	c, err := env.RequireAPI()
	if err != nil {
		return deviceForPlan{}, err
	}
	var d deviceForPlan
	if err := c.Get(ctx, api.Path("device/%s", id), url.Values{"fields": {"default"}}, &d); err != nil {
		return deviceForPlan{}, err
	}
	return d, nil
}

// userOwned reports whether the device still belongs to a person. A device with
// no tags belongs to a person (or has unknown ownership, failing closed as an
// irreversible identity change); a device carrying tags is already tag-owned
// even when Tailscale reports the enrolling user's login in User rather than
// "tagged-devices" (design §5.2).
func userOwned(d deviceForPlan) bool {
	return len(d.Tags) == 0
}

// statusApprovalPending is the status of a plan whose approval window is open on the owner's
// Mac, in plan_apply's answer and in plan_status's.
const statusApprovalPending = "approval_pending"

// writeConfigured reports whether the named context can reach a write: it has a write
// credential, or the gate names a Touch ID approver that setup has pinned on a system that
// runs the helper (ruling C2, R3-03). A plan whose context has neither could never run, so
// the planner refuses to make one.
func writeConfigured(env *registry.Env, contextName string) bool {
	if env == nil || env.Config == nil {
		return false
	}
	return env.Config.Config.WriteRoute(contextName, env.TouchID)
}

// noWriteRouteMessage is why a context has no write route: it has no write credential and no
// Touch ID approver, or its approver cannot approve a plan here and the gap says what is
// missing.
func noWriteRouteMessage(env *registry.Env) string {
	if env != nil && env.Config != nil {
		if gap := env.Config.Config.Gate.ApproverGap(env.TouchID); gap != "" {
			return "the Touch ID approver cannot approve a plan here (" + gap + ") and the selected context has no write credential, so it cannot build a plan that will run"
		}
	}
	return "the selected context has no write credential and no Touch ID approver, so it cannot build a plan that will run"
}

// planStore is the plans directory of the loaded configuration.
func planStore(env *registry.Env) (plan.Store, error) {
	if env == nil || env.Config == nil {
		return plan.Store{}, tkerr.New(tkerr.PlanInvalid, "no configuration is loaded, so there is no plans directory",
			"configure a context, or set gate.plansDir")
	}
	return plan.Store{Dir: plan.Dir(env.Config.Config.Gate.PlansDir, env.Config.Dirs.State), Now: env.Now}, nil
}

// planRequester is who the plan records: the surface's caller, never a tool
// argument. A call without a caller (a direct test) is the command line's.
func planRequester(ctx context.Context) plan.Requester {
	caller := registry.CallOf(ctx).Caller
	r := plan.Requester{Kind: caller.Kind, Client: caller.Client}
	if r.Kind == "" {
		r.Kind = "cli"
	}
	if r.Client == "" {
		r.Client = "tailkeeper"
	}
	return r
}

// planContext refuses a call with no selected context: a plan names one, and its
// child reads that context's write provider.
func planContext(env *registry.Env) (string, error) {
	if env == nil || env.Context == "" {
		return "", tkerr.New(tkerr.ConfigInvalid, "no configuration context is selected, so no plan can name one",
			"pass --context, set TAILKEEPER_CONTEXT, or set defaultContext")
	}
	return env.Context, nil
}

func deviceSetTags(ctx context.Context, env *registry.Env, in DeviceSetTagsInput) (registry.PlanReceipt, error) {
	if !platform.Plans {
		return registry.PlanReceipt{}, tkerr.New(tkerr.FeatureUnavailable, platform.PlansReason,
			"make the change in the Tailscale admin console")
	}
	ctxName, err := planContext(env)
	if err != nil {
		return registry.PlanReceipt{}, err
	}
	if !writeConfigured(env, ctxName) {
		return registry.PlanReceipt{}, tkerr.New(tkerr.CredentialClassDisabled,
			noWriteRouteMessage(env),
			"configure the context's write provider as exec or oidc, or on a Mac set up the Touch ID approver with setup_writes")
	}
	desired, err := normalizeTags(in.Tags)
	if err != nil {
		return registry.PlanReceipt{}, err
	}
	d, err := readDeviceForPlan(ctx, env, in.Device)
	if err != nil {
		return registry.PlanReceipt{}, err
	}
	current := append([]string{}, d.Tags...)
	sort.Strings(current)
	if err := checkTagChange(desired, current); err != nil {
		return registry.PlanReceipt{}, err
	}
	p, err := tagPlan(ctx, env, in.Device, desired, current, userOwned(d))
	if err != nil {
		return registry.PlanReceipt{}, err
	}
	st, err := planStore(env)
	if err != nil {
		return registry.PlanReceipt{}, err
	}
	if st.Exists(p.ID) {
		existing, err := st.Load(p.ID)
		if err != nil {
			return registry.PlanReceipt{}, err
		}
		return receipt(env, existing), nil
	}
	// A concurrent identical call may have written the same plan between the check and
	// the save: SaveOnce returns that plan, the idempotent answer a retry expects
	// (design §8.5).
	saved, _, err := st.SaveOnce(p)
	if err != nil {
		return registry.PlanReceipt{}, err
	}
	return receipt(env, saved), nil
}

// checkTagChange refuses what cannot make a valid plan (design §5.2). A device that
// carries a tag the helper's parser refuses (plan.ValidTag: too long, upper case, an
// underscore, no prefix, an empty name) has no plan the helper could read, because the
// tag sits in the plan's pre-image: the planner says so before it seals anything, and
// never repeats a tag it took from the tailnet.
func checkTagChange(desired, current []string) error {
	for _, tag := range current {
		if !plan.ValidTag(tag) {
			return tkerr.New(tkerr.ValidationFailed,
				"the device carries a tag tailkeeper cannot approve a change to",
				"make the change in the admin console; tailkeeper approves tags that are tag: and 1 to 64 characters of a-z, 0-9 or -")
		}
	}
	switch {
	case len(desired) == 0 && len(current) > 0:
		return validationf("tags cannot be empty on a tagged device: Tailscale cannot give the device back to its user")
	case slices.Equal(desired, current):
		return validationf("the device already has these tags")
	}
	return nil
}

// tagEffects is the effect list and effective tier of one change (design §5.2).
func tagEffects(owned bool, added []string) ([]string, registry.Tier) {
	switch {
	case owned:
		if len(added) > 0 {
			return []string{"identity_change", "access_grant"}, registry.TierIrreversible
		}
		return []string{"identity_change"}, registry.TierIrreversible
	case len(added) > 0:
		return []string{"access_grant"}, registry.TierEscalation
	}
	return []string{"access_revoke"}, registry.TierReversible
}

// tagPlan builds and seals one plan from the device's state.
func tagPlan(ctx context.Context, env *registry.Env, device string, desired, current []string, owned bool) (plan.Plan, error) {
	ctxName, err := planContext(env)
	if err != nil {
		return plan.Plan{}, err
	}
	args, err := plan.Canonical(DeviceSetTagsInput{Device: device, Tags: desired})
	if err != nil {
		return plan.Plan{}, tkerr.Wrap(tkerr.Internal, err, "cannot encode the plan's arguments", "")
	}
	requester := planRequester(ctx)
	tailnet := env.Tailnet
	if tailnet == "" && env.API != nil {
		tailnet = env.API.Tailnet()
	}
	projection, err := tagProjection(current)
	if err != nil {
		return plan.Plan{}, err
	}
	preImage, err := plan.Canonical(current)
	if err != nil {
		return plan.Plan{}, tkerr.Wrap(tkerr.Internal, err, "cannot encode the plan's pre-image", "")
	}
	effects, tier := tagEffects(owned, minusStrings(desired, current))
	undo := "restore_pre_image"
	if owned {
		undo = "not_possible"
	}
	now := env.Clock()
	p := plan.Plan{
		Version:       plan.Version,
		ID:            plan.NewID("device_set_tags", args, ctxName, requester.Kind, requester.Client, now),
		Context:       ctxName,
		TailnetID:     tailnet,
		Requester:     requester,
		Created:       now.UTC(),
		Expires:       now.UTC().Add(planTTL),
		EffectiveTier: string(tier),
		Flags:         []string{},
		Steps: []plan.Step{{
			Tool:         "device_set_tags",
			Effects:      effects,
			Tier:         string(tier),
			Credential:   "write",
			Scopes:       []string{"devices:core"},
			Args:         args,
			Precondition: plan.Precondition{Kind: "projection", Value: projection},
			PreImage:     preImage,
			Undo:         undo,
			Summary:      "Set tags on device " + device + " to " + strings.Join(desired, ", "),
			Operations:   []string{"POST " + api.Path("device/%s/tags", device)},
		}},
	}
	if err := plan.Seal(&p); err != nil {
		return plan.Plan{}, tkerr.Wrap(tkerr.Internal, err, "cannot seal the plan", "")
	}
	return p, nil
}

// approveVia says how the plan with this ID is approved. When the gate names the Touch ID
// helper and no signer list is configured, plan_apply opens the helper's window and the
// command line does the same; otherwise the owner signs on the command line and applies.
func approveVia(env *registry.Env, id string) []string {
	if env != nil && env.Config != nil {
		g := env.Config.Config.Gate
		if _, ok := g.TouchID(); ok && g.AllowedSigners == "" {
			return []string{"plan_apply " + id, "tailkeeper plan apply " + id}
		}
	}
	return []string{"tailkeeper plan sign " + id, "tailkeeper plan apply " + id}
}

// receipt is the plan-gated tool's answer: what to approve, and how.
func receipt(env *registry.Env, p plan.Plan) registry.PlanReceipt {
	return registry.PlanReceipt{
		Status:        "approval_required",
		PlanID:        p.ID,
		Digest:        p.Digest,
		Expires:       p.Expires.UTC().Format(time.RFC3339),
		EffectiveTier: p.EffectiveTier,
		Summary:       p.Steps[0].Summary,
		ApproveVia:    approveVia(env, p.ID),
	}
}

// minusStrings returns the items of a that are not in b, keeping a's order.
func minusStrings(a, b []string) []string {
	inB := make(map[string]bool, len(b))
	for _, s := range b {
		inB[s] = true
	}
	var out []string
	for _, s := range a {
		if !inB[s] {
			out = append(out, s)
		}
	}
	return out
}

// planTools are the plan-control tools of this slice.
func planTools() []registry.Tool {
	return []registry.Tool{
		registry.Define(registry.Meta{
			Name: "device_set_tags", Area: "devices", Verb: "set-tags",
			Summary:    "Set a device's tags; returns a plan that needs approval before it runs.",
			Tier:       registry.TierReversible,
			Stage:      registry.StageGA,
			Credential: registry.CredWrite,
			Plans:      true,
			Scopes:     []string{"devices:core"},
			Operations: []string{"POST /device/{deviceId}/tags"},
		}, deviceSetTags),
		registry.Define(registry.Meta{
			Name: "plan_status", Area: "plan", Verb: "status",
			Summary:    "Show a plan's status without running it; approval_pending means the approval window is open on the owner's Mac.",
			Tier:       registry.TierLocal,
			Stage:      registry.StageGA,
			Credential: registry.CredNone,
			CoreOnly:   true,
		}, planStatus),
		registry.Define(registry.Meta{
			Name: "plan_apply", Area: "plan", Verb: "apply",
			Summary:    "Run an approved plan after re-checking the gate; returns the plan's status (applied, failed, outcome_unknown or approval_pending) and its results.",
			Tier:       registry.TierEscalation,
			Stage:      registry.StageGA,
			Credential: registry.CredWrite,
			Plans:      true,
			CoreOnly:   true,
			Scopes:     []string{"devices:core"},
			Operations: []string{"POST /device/{deviceId}/tags"},
		}, planApply),
	}
}

// PlanApplyInput names the plan to run.
type PlanApplyInput struct {
	PlanID string `json:"planId" jsonschema:"the approved plan's ID"`
}

// PlanApplyOutput says what the plan's step did, or that the approval window is still open.
type PlanApplyOutput struct {
	PlanID  string        `json:"planId"`
	Status  string        `json:"status" jsonschema:"applied, failed, outcome_unknown or approval_pending"`
	Results []plan.Result `json:"results"`
	Message string        `json:"message,omitempty" jsonschema:"what to do next, when the status is approval_pending"`
}

// approvalPendingMessage is what an agent that is told approval_pending needs to hear: the
// window is open, plan_status tells the outcome, a second plan_apply is for a plan whose
// status is plain pending again, and cancelling a plan_apply closes nothing the agent can
// reach. This call has answered, so by MCP's rules a cancel for it is ignored; a later
// plan_apply joins the window the first call opened and leaves it when it is cancelled. Only
// the server shutting down closes the window early, besides the owner and the helper's bound.
const approvalPendingMessage = "The approval window is open on the owner's Mac. Call plan_status to see the outcome; " +
	"do not call plan_apply again unless the status is pending. " +
	"Cancelling this call does not close the window, and neither does cancelling a later plan_apply call for the same plan: " +
	"the owner answers it, the helper closes it after 15 minutes, or it closes when this server shuts down."

func planApply(ctx context.Context, env *registry.Env, in PlanApplyInput) (PlanApplyOutput, error) {
	if env.ApplyPlan == nil {
		return PlanApplyOutput{}, tkerr.New(tkerr.Internal, "this surface cannot apply plans", "run the plan with `tailkeeper plan apply`")
	}
	p, err := env.ApplyPlan(ctx, in.PlanID)
	if errors.Is(err, approval.ErrPending) {
		// The person has not answered yet. The window stays open and the session goes on:
		// this is no failure, and plan_status says how it ends.
		return PlanApplyOutput{PlanID: in.PlanID, Status: statusApprovalPending, Results: []plan.Result{}, Message: approvalPendingMessage}, nil
	}
	if err != nil {
		// A result exists even when an error is joined (the result line could not be
		// written), and it is what says whether the change landed.
		return PlanApplyOutput{}, executor.WithResults(err, p)
	}
	if err := executor.OutcomeError(p); err != nil {
		return PlanApplyOutput{}, err
	}
	return PlanApplyOutput{PlanID: p.ID, Status: plan.AppliedStatus(p), Results: p.Results}, nil
}

// PlanStatusInput names one plan.
type PlanStatusInput struct {
	PlanID string `json:"planId" jsonschema:"the plan ID a tool result returned"`
}

// PlanStatusOutput says what a plan is waiting for. It never carries the plan's
// arguments.
type PlanStatusOutput struct {
	PlanID        string   `json:"planId"`
	Status        string   `json:"status" jsonschema:"pending, approval_pending, applied, failed, outcome_unknown, denied, expired or used"`
	EffectiveTier string   `json:"effectiveTier,omitempty"`
	Summary       string   `json:"summary,omitempty" tk:"untrusted"`
	Digest        string   `json:"digest,omitempty"`
	Expires       string   `json:"expires,omitempty"`
	ApproveVia    []string `json:"approveVia,omitempty"`
	LastAttempt   string   `json:"lastAttempt,omitempty" jsonschema:"how the last approval of this plan failed, while the plan is pending again"`
}

// describePlan fills the fields that say which change a plan makes.
func describePlan(out *PlanStatusOutput, p plan.Plan) {
	out.EffectiveTier, out.Digest = p.EffectiveTier, p.Digest
	out.Expires = p.Expires.UTC().Format(time.RFC3339)
	if len(p.Steps) > 0 {
		out.Summary = p.Steps[0].Summary
	}
}

func planStatus(_ context.Context, env *registry.Env, in PlanStatusInput) (PlanStatusOutput, error) {
	st, err := planStore(env)
	if err != nil {
		return PlanStatusOutput{}, err
	}
	var attempt registry.ApprovalStatus
	if env.ApprovalStatus != nil {
		attempt, _ = env.ApprovalStatus(in.PlanID)
	}
	if attempt.Pending {
		// The window is open, so the store calls the plan used (it is claimed). The plan
		// file says which change is waiting; a file that cannot be read leaves the status.
		out := PlanStatusOutput{PlanID: in.PlanID, Status: statusApprovalPending}
		if p, err := st.Load(in.PlanID); err == nil {
			describePlan(&out, p)
		}
		return out, nil
	}
	state, err := st.State(in.PlanID)
	if err != nil {
		return PlanStatusOutput{}, err
	}
	out := PlanStatusOutput{PlanID: in.PlanID, Status: state.Status}
	if state.Status != plan.StatusPending {
		return out, nil
	}
	describePlan(&out, state.Plan)
	out.ApproveVia = approveVia(env, state.Plan.ID)
	out.LastAttempt = attempt.LastAttempt
	return out, nil
}
