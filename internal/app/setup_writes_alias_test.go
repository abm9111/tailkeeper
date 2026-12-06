//go:build !windows

package app

import (
	"context"
	"slices"
	"testing"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
	"github.com/abm9111/tailkeeper/internal/registry"
)

// The tags in setup_writes' answer belong to the call that got it. The tool's display step
// rewrites an answer in place (a slice of strings is rewritten element by element), so an answer
// that shared its backing array with the tags the setup session was started with, or with the
// finished setup's remembered outcome, would let that rewrite race with the helper's session
// and change what a later call is told.
func TestSetupResultCopiesTheTagsItReports(t *testing.T) {
	asked := []string{"tag:a", "tag:b"}
	pending, err := setupResult(approval.SetupOutcome{}, asked, approval.ErrPending)
	if err != nil || pending.Status != "setup_pending" {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	pending.Tags[0] = "tag:rewritten"
	if !slices.Equal(asked, []string{"tag:a", "tag:b"}) {
		t.Errorf("rewriting the pending answer rewrote the tags the session holds: %v", asked)
	}
	remembered := approval.SetupOutcome{Tags: []string{"tag:a", "tag:b"}}
	done, err := setupResult(remembered, nil, nil)
	if err != nil || done.Status != "configured" {
		t.Fatalf("done = %+v, %v", done, err)
	}
	done.Tags[1] = "tag:rewritten"
	if !slices.Equal(remembered.Tags, []string{"tag:a", "tag:b"}) {
		t.Errorf("rewriting the configured answer rewrote the remembered outcome: %v", remembered.Tags)
	}
}

// A finished setup is remembered, and what one call does to its answer changes nothing a later
// check is told.
func TestSetupWritesAnswerOfAFinishedSetupSharesNoTagsWithALaterCheck(t *testing.T) {
	rig := newSetupRig(t, policyReady, setupConfig)
	bundleTeam(t, approvalTeam)
	f := helpertest.New(t, helpertest.SetupKeys)
	a := rig.build(f.Factory(), nil)
	ctx := context.Background()
	done, err := a.SetupWrites(ctx, registry.SetupWritesRequest{Tags: []string{"tag:a", "tag:b"}})
	if err != nil || done.Status != "configured" {
		t.Fatalf("setup = %+v, %v, want configured", done, err)
	}
	done.Tags[0] = "tag:rewritten"
	again, err := a.SetupWrites(ctx, registry.SetupWritesRequest{Check: true})
	if err != nil || !slices.Equal(again.Tags, []string{"tag:a", "tag:b"}) {
		t.Errorf("check after the rewrite = %+v, %v, want the remembered tags unchanged", again, err)
	}
}
