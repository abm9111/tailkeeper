package app

import (
	"context"
	"path/filepath"
	"time"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// PlanStore is the plans directory of the loaded configuration.
func (a *App) PlanStore() (plan.Store, error) {
	if a == nil || a.Loaded == nil {
		return plan.Store{}, tkerr.New(tkerr.ConfigMissing, "no configuration is loaded, so there is no plans directory",
			"create a configuration; tailkeeper never guesses one")
	}
	dir := a.Loaded.Config.Gate.PlansDir
	if dir == "" {
		dir = filepath.Join(a.Loaded.Dirs.State, "plans")
	}
	return plan.Store{Dir: dir}, nil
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

// ApplyPlan verifies a plan's signature when it has no approval yet, records the
// approval beside the sealed digest, then runs the executor. It is what the MCP
// plan_apply tool calls: the owner signs on the command line, and the agent applies.
func (a *App) ApplyPlan(ctx context.Context, id string) (plan.Plan, error) {
	st, err := a.PlanStore()
	if err != nil {
		return plan.Plan{}, err
	}
	p, err := st.Load(id)
	if err != nil {
		return plan.Plan{}, err
	}
	if p.Approval == nil {
		approval, err := executor.VerifySignature(ctx, st, a.GateConfigOrZero(), p, time.Now())
		if err != nil {
			return plan.Plan{}, err
		}
		if _, err := st.Approve(id, approval); err != nil {
			return plan.Plan{}, err
		}
	}
	return executor.Apply(ctx, a, st, id)
}

// GateConfigOrZero is GateConfig without the state directory.
func (a *App) GateConfigOrZero() config.Gate {
	g, _ := a.GateConfig()
	return g
}
