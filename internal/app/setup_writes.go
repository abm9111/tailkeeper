package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abm9111/tailkeeper/internal/acl"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// tailkeeperTag is the tag of the write client. The policy must let it own every tag
// tailkeeper manages, and no other (ruling C8, decision D7).
const tailkeeperTag = "tag:tailkeeper"

// teamIDOf reads the Team ID the helper bundle at a path was signed with. It is a variable so
// that a test can say what the bundle says without running the code-signing tool.
var teamIDOf = approver.TeamIDOf

// The words setup_writes answers with.
const (
	setupPendingMessage = "The Touch ID setup window is open on the owner's Mac. The owner follows its steps; " +
		"call setup_writes again with check set to true to see how it ended. " +
		"The policy was checked just now, and tailkeeper does not watch it afterwards."
	setupDoneMessage = "Setup finished. Restart the MCP server so the write tools appear."
)

// SetupWrites is Env.SetupWrites (ruling C8): it checks that the live policy lets
// tag:tailkeeper own the chosen tags, opens the helper's setup window with the selected
// tailnet and, once the helper's keys arrive, writes the gate.approver block that pins them.
// A call with Check reports on a setup that is running or has finished and starts nothing.
//
// An MCP caller waits approval.SetupPending and is then told setup_pending, while the window
// stays open; every other caller (the command line) waits for the end. A caller whose
// context ends cancels the window.
func (a *App) SetupWrites(ctx context.Context, in registry.SetupWritesRequest) (registry.SetupWritesResult, error) {
	svc, err := a.setupService()
	if err != nil {
		return registry.SetupWritesResult{}, err
	}
	if in.Check {
		return a.checkSetup(ctx, svc)
	}
	if len(in.Tags) == 0 {
		return registry.SetupWritesResult{}, tkerr.New(tkerr.ValidationFailed, "a setup names no tags",
			"call setup_writes with the tags tailkeeper may manage, 1 to 16 of them")
	}
	if err := a.requireUserConfig(); err != nil {
		return registry.SetupWritesResult{}, err
	}
	a.setupMu.Lock()
	session, err := a.startSetup(ctx, svc, in.Tags)
	a.setupMu.Unlock()
	if err != nil {
		return registry.SetupWritesResult{}, err
	}
	wait := time.Duration(0)
	if registry.CallOf(ctx).Caller.Kind == "mcp" {
		wait = approval.SetupPending
	}
	out, err := session.Wait(ctx, wait)
	return setupResult(out, in.Tags, err)
}

// setupService is the approval service, or why there is none: the helper is a macOS app, and
// a process that cannot start it has no service.
func (a *App) setupService() (*approval.Service, error) {
	if !touchIDSupported {
		return nil, tkerr.New(tkerr.UnsupportedTarget, "the Touch ID helper works on macOS only",
			"run setup_writes on the Mac that has the helper")
	}
	svc := a.ApprovalService()
	if svc == nil {
		return nil, tkerr.New(tkerr.UnsupportedTarget, "this process cannot start the Touch ID helper",
			"run setup_writes from the MCP server or the command line on the Mac that has the helper")
	}
	return svc, nil
}

// requireUserConfig refuses a setup whose result could not be written down: the pin goes to
// the user configuration, and the system configuration is the administrator's.
func (a *App) requireUserConfig() error {
	if a == nil || a.Loaded == nil {
		return tkerr.New(tkerr.ConfigMissing, "no configuration is loaded, so setup has no file to write the approver block to",
			"create the user configuration; tailkeeper never guesses one")
	}
	if a.Loaded.Source != config.SourceUser {
		return tkerr.New(tkerr.ConfigUnsafe, "the configuration in use is the system configuration "+sanitize.String(a.Loaded.Path, 200)+", which tailkeeper does not change",
			"ask the administrator to add the gate.approver block to it after setup, or set the helper up on a Mac that reads a user configuration")
	}
	return nil
}

// startSetup starts the setup for the tags, or joins the one that is running for the same
// tags. The caller holds setupMu, so two calls cannot both start one. Nothing is asked of the
// helper until the policy, the helper path and the Team ID are settled.
func (a *App) startSetup(ctx context.Context, svc *approval.Service, tags []string) (*approval.Session[approval.SetupOutcome], error) {
	if live, ok := svc.LookupSetup(a.Tailnet); ok && live.Running() {
		if !slices.Equal(a.setupTags[a.Tailnet], tags) {
			return nil, tkerr.New(tkerr.Conflict, "a setup for other tags is already running",
				"finish or close the setup window that is open, or call setup_writes again with the same tags")
		}
		return live, nil
	}
	if err := a.checkLivePolicy(ctx, tags); err != nil {
		return nil, err
	}
	block, _ := a.Loaded.Config.Gate.TouchID()
	teamID, err := a.setupTeamID(ctx, block)
	if err != nil {
		return nil, err
	}
	session, err := svc.Setup(approval.SetupRequest{
		Key: a.Tailnet, HelperPath: block.Path(), TeamID: teamID,
		Body: approver.SetupBody{Epoch: approver.SecurityEpoch, Tags: tags, TailnetID: a.Tailnet},
	}, a.setupFinalizer(block, teamID, tags))
	if err != nil {
		return nil, err
	}
	if a.setupTags == nil {
		a.setupTags = map[string][]string{}
	}
	a.setupTags[a.Tailnet] = slices.Clone(tags)
	return session, nil
}

// setupTeamID is the Team ID the helper must be signed with: the one the configuration pinned
// at an earlier setup, else the one the bundle carries now (decision D2: trust on first use,
// from the helper path the configuration names or the default). The pin is what the launcher
// checks at every launch after this.
func (a *App) setupTeamID(ctx context.Context, block config.Approver) (string, error) {
	if block.TeamID != "" {
		return block.TeamID, nil
	}
	return teamIDOf(ctx, block.Path())
}

// checkLivePolicy reads the live policy and refuses a setup the policy does not allow.
func (a *App) checkLivePolicy(ctx context.Context, tags []string) error {
	c, err := a.Env.RequireAPI()
	if err != nil {
		return err
	}
	d, err := c.GetPolicyDetails(ctx)
	if err != nil {
		return err
	}
	doc, err := acl.Parse(ctx, d.Text)
	if err == nil {
		var access *acl.Access
		if access, err = acl.ReadAccess(ctx, doc); err == nil {
			return checkSetupPolicy(access.TagOwners, tags)
		}
	}
	var ae *acl.Error
	if errors.As(err, &ae) {
		return tkerr.New(tkerr.APIError, "tailkeeper cannot read the live policy: "+sanitize.String(ae.Error(), 300),
			"fix the policy in the admin console, then run setup_writes again")
	}
	return err
}

// maxNamed is how many tag names a policy message lists before it counts the rest.
const maxNamed = 5

// checkSetupPolicy refuses a policy that does not give tag:tailkeeper exactly the chosen
// tags (ruling C8, decision D7): every chosen tag must have a tagOwners entry that lists
// tag:tailkeeper, tag:tailkeeper must have an entry of its own, and no tag that was not
// chosen may list it. The error names each problem and gives the tagOwners entries that would
// put it right. A group that lists tag:tailkeeper is not followed: the check is of the
// policy as it is now.
func checkSetupPolicy(owners map[string][]string, tags []string) error {
	var problems, lines []string
	for _, tag := range tags {
		listed, ok := owners[tag]
		if ok && slices.Contains(listed, tailkeeperTag) {
			continue
		}
		problems = append(problems, "the policy does not let "+tailkeeperTag+" own "+tag)
		lines = append(lines, ownersLine(tag, append(slices.Clone(listed), tailkeeperTag)))
	}
	if _, ok := owners[tailkeeperTag]; !ok {
		problems = append(problems, tailkeeperTag+" has no tagOwners entry of its own")
		lines = append(lines, ownersLine(tailkeeperTag, []string{"autogroup:admin"}))
	}
	extra := ownedOutside(owners, tags)
	if len(extra) > 0 {
		problems = append(problems, tailkeeperTag+" also owns "+named(extra)+", which were not chosen")
	}
	if len(problems) == 0 {
		return nil
	}
	var hint []string
	if len(lines) > 0 {
		hint = append(hint, "in the policy's tagOwners section have these entries (an entry that exists keeps its owners and gains "+tailkeeperTag+"): "+strings.Join(lines, " "))
	}
	if len(extra) > 0 {
		hint = append(hint, "remove "+tailkeeperTag+" from the owners of "+named(extra)+", or choose them too")
	}
	hint = append(hint, "then run setup_writes again; the policy is checked as it is now, and a group that lists "+tailkeeperTag+" can change later")
	return tkerr.New(tkerr.ValidationFailed, "the policy does not match the tags chosen: "+strings.Join(problems, "; "), strings.Join(hint, ". "))
}

// ownersLine is a tagOwners entry as the policy file writes it. The owners are the policy's
// own text, so each is escaped.
func ownersLine(tag string, owners []string) string {
	quoted := make([]string, len(owners))
	for i, o := range owners {
		quoted[i] = strconv.Quote(sanitize.String(o, 96))
	}
	return strconv.Quote(tag) + ": [" + strings.Join(quoted, ", ") + "],"
}

// ownedOutside lists the tags, other than tag:tailkeeper and the chosen ones, whose owners
// include tag:tailkeeper, sorted.
func ownedOutside(owners map[string][]string, chosen []string) []string {
	var out []string
	for tag, listed := range owners {
		if tag != tailkeeperTag && !slices.Contains(chosen, tag) && slices.Contains(listed, tailkeeperTag) {
			out = append(out, tag)
		}
	}
	sort.Strings(out)
	return out
}

// named lists tag names from the policy, escaped, up to maxNamed of them and a count of the
// rest.
func named(tags []string) string {
	shown := make([]string, 0, maxNamed)
	for _, t := range tags[:min(len(tags), maxNamed)] {
		shown = append(shown, sanitize.String(t, 96))
	}
	out := strings.Join(shown, ", ")
	if rest := len(tags) - len(shown); rest > 0 {
		out += " and " + strconv.Itoa(rest) + " more"
	}
	return out
}

// setupFinalizer is the SetupFinalize of one setup: it turns what the helper did into the
// outcome. The helper's keys are pinned (ruling C3): their hash and the Team ID are written
// to the user configuration as the gate.approver block. A refusal, a cancel and a timeout
// write nothing.
func (a *App) setupFinalizer(block config.Approver, teamID string, tags []string) approval.SetupFinalize {
	return func(rep approver.SetupReport, runErr error) (approval.SetupOutcome, error) {
		if err := setupFailure(rep, runErr); err != nil {
			return approval.SetupOutcome{}, err
		}
		pin := config.Approver{Kind: config.KindTouchID, TeamID: teamID, KeySetHash: approver.KeySetHash(rep.Keys)}
		if block.HelperPath != "" && block.HelperPath != config.DefaultHelperPath {
			pin.HelperPath = block.HelperPath
		}
		if err := config.WriteApprover(a.Loaded, pin); err != nil {
			return approval.SetupOutcome{}, pasteByHand(err, pin)
		}
		return approval.SetupOutcome{Keys: rep.Keys, KeySetHash: pin.KeySetHash, Tags: tags}, nil
	}
}

// setupFailure is the error of a setup that did not end in the helper's keys, or nil when
// they arrived.
func setupFailure(rep approver.SetupReport, runErr error) error {
	switch {
	case errors.Is(runErr, approver.ErrCancelled):
		return tkerr.New(tkerr.ApprovalDenied, "the setup was cancelled before the helper was asked", "run setup_writes again")
	case runErr != nil:
		return runErr
	case rep.TimedOut:
		return tkerr.New(tkerr.ApprovalTimeout, "nobody finished the setup window in time",
			"run setup_writes again and finish the steps in the window")
	case rep.HasResult && rep.CancelSent && rep.Result.Outcome == "refused" && rep.Result.Refusal == "cancelled":
		return tkerr.New(tkerr.ApprovalDenied, "the setup was cancelled", "run setup_writes again to start over")
	case rep.HasResult:
		return approver.RefusalError(rep.Result)
	case len(rep.Keys) == 0:
		return tkerr.New(tkerr.Internal, "the helper ended the setup without its keys", "run setup_writes again, and report it if it fails twice")
	}
	return nil
}

// pasteByHand is the error of a setup the helper finished and tailkeeper could not record.
// The helper is set up now, and a second setup would be refused as already configured, so
// the error carries the exact block to add by hand.
func pasteByHand(cause error, pin config.Approver) error {
	block, err := json.Marshal(pin)
	if err != nil {
		return tkerr.Wrap(tkerr.Internal, err, "cannot encode the approver block", "")
	}
	e := tkerr.From(cause)
	return tkerr.Wrap(e.Code, cause,
		"the helper is set up, but tailkeeper could not write its pin to the configuration ("+sanitize.String(e.Message, 300)+
			"); add this under \"gate\" in the user configuration by hand: \"approver\": "+string(block),
		"after you add it, restart the MCP server so the write tools appear")
}

// checkSetup answers a call with Check: the setup that is running, or the one that finished
// (its outcome or its error), or that no setup is running. A finished setup is remembered for
// the service's retention, so a second check says the same.
func (a *App) checkSetup(ctx context.Context, svc *approval.Service) (registry.SetupWritesResult, error) {
	session, ok := svc.LookupSetup(a.Tailnet)
	if !ok {
		return registry.SetupWritesResult{}, tkerr.New(tkerr.ValidationFailed, "no setup is running",
			"call setup_writes with the tags to start one")
	}
	a.setupMu.Lock()
	tags := slices.Clone(a.setupTags[a.Tailnet])
	a.setupMu.Unlock()
	if session.Running() {
		return setupResult(approval.SetupOutcome{}, tags, approval.ErrPending)
	}
	out, err := session.Wait(ctx, 0)
	return setupResult(out, tags, err)
}

// setupResult is how a setup stands: pending while its window is open, the error it ended
// in, or configured with the restart notice. The tags in the answer are a copy: the tool's
// display step rewrites an answer in place, and the session, a later check and the
// finished setup's remembered outcome all hold the slices these came from.
func setupResult(out approval.SetupOutcome, tags []string, err error) (registry.SetupWritesResult, error) {
	switch {
	case errors.Is(err, approval.ErrPending):
		return registry.SetupWritesResult{Status: "setup_pending", Tags: slices.Clone(tags), Message: setupPendingMessage}, nil
	case err != nil:
		return registry.SetupWritesResult{}, err
	}
	return registry.SetupWritesResult{Status: "configured", Tags: slices.Clone(out.Tags), Message: setupDoneMessage, RestartRequired: true}, nil
}
