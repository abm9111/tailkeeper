package app

import (
	"context"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// PlanStore is the plans directory of the loaded configuration.
func (a *App) PlanStore() (plan.Store, error) {
	if a == nil || a.Loaded == nil {
		return plan.Store{}, tkerr.New(tkerr.ConfigMissing, "no configuration is loaded, so there is no plans directory",
			"create a configuration; tailkeeper never guesses one")
	}
	return plan.Store{Dir: plan.Dir(a.Loaded.Config.Gate.PlansDir, a.Loaded.Dirs.State)}, nil
}

// GateConfig is the gate settings and the state directory of the kill switch.
func (a *App) GateConfig() (config.Gate, string) {
	if a == nil || a.Loaded == nil {
		return config.Gate{}, ""
	}
	return a.Loaded.Config.Gate, a.Loaded.Dirs.State
}

// ContextName is the selected configuration context's name.
func (a *App) ContextName() string {
	if a == nil {
		return ""
	}
	return a.Context
}

// WriteProvider returns the selected context's write provider.
func (a *App) WriteProvider() (config.Provider, bool) {
	if a == nil || a.Loaded == nil {
		return config.Provider{}, false
	}
	cctx, ok := a.Loaded.Config.Contexts[a.Context]
	if !ok || cctx.Credentials.Write == nil {
		return config.Provider{}, false
	}
	return *cctx.Credentials.Write, true
}

// ApprovalService is the process's one approval service, or nil where the Touch ID helper
// cannot run. It makes *App an executor.TouchIDApp.
func (a *App) ApprovalService() *approval.Service {
	if a == nil {
		return nil
	}
	return a.Approval
}

// ApplyPlan runs a plan. It is what the MCP plan_apply tool calls. A plan with a signature
// beside it takes the SSH route: the executor verifies the signature and re-checks the gate
// with that approval. A plan with none, under a gate that names the Touch ID helper, takes
// the helper's route and waits for the person at most approval.DefaultPending: a window still
// open then ends the call with approval.ErrPending, and the session goes on (ruling C5).
func (a *App) ApplyPlan(ctx context.Context, id string) (plan.Plan, error) {
	st, err := a.PlanStore()
	if err != nil {
		return plan.Plan{}, err
	}
	return executor.ApplyPendingWith(ctx, a, st, id, approval.DefaultPending, nil)
}

// maxLastAttempt bounds the text of a plan's last failed attempt.
const maxLastAttempt = 300

// ApprovalStatusOf is Env.ApprovalStatus: the window of the plan's approval is open now, or
// its last attempt failed and is still remembered. The attempt reads "<code>: <message>"
// from the error Go made, with every invisible character shown as an escape.
func (a *App) ApprovalStatusOf(id string) (registry.ApprovalStatus, bool) {
	svc := a.ApprovalService()
	if svc == nil {
		return registry.ApprovalStatus{}, false
	}
	if live, ok := svc.LookupApprove(id); ok && live.Running() {
		return registry.ApprovalStatus{Pending: true}, true
	}
	if at, ok := svc.LastAttempt(id); ok {
		return registry.ApprovalStatus{LastAttempt: sanitize.String(at.Code+": "+at.Message, maxLastAttempt)}, true
	}
	return registry.ApprovalStatus{}, false
}
