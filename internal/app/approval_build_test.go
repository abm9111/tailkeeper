package app

import (
	"context"
	"sync"
	"testing"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/approver"
	"github.com/abm9111/tailkeeper/internal/approver/helpertest"
)

// approvalTeam is the made-up Team ID the approver blocks of these tests are pinned with. The
// fake helper ignores the Team ID.
const approvalTeam = "ABCDE12345"

// A service is made where the helper can run, and only there: the executor refuses the Touch
// ID route with unsupported_target when the App has none.
func TestBuildCreatesTheApprovalServiceOnlyOnMac(t *testing.T) {
	for _, c := range []struct {
		name string
		mac  bool
	}{
		{"on a Mac", true},
		{"anywhere else", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			was := touchIDSupported
			touchIDSupported = c.mac
			t.Cleanup(func() { touchIDSupported = was })
			a, err := Build(context.Background(), Options{Dirs: dirs(t, ""), Stat: noCLI})
			if err != nil {
				t.Fatal(err)
			}
			if c.mac {
				if a.Approval == nil {
					t.Fatal("Build made no approval service where the helper can run")
				}
				t.Cleanup(a.Approval.Close)
			} else if a.Approval != nil {
				t.Fatal("Build made an approval service where the helper cannot run")
			}
			if a.ApprovalService() != a.Approval {
				t.Error("ApprovalService is not the service Build made")
			}
			if a.Env.ApprovalStatus == nil {
				t.Error("Build did not wire Env.ApprovalStatus")
			}
		})
	}
}

// Options.NewLauncher reaches the service: a session it starts asks that factory for its
// launcher, with the helper path and Team ID the caller gave.
func TestBuildHandsTheLauncherFactoryToTheService(t *testing.T) {
	was := touchIDSupported
	touchIDSupported = true
	t.Cleanup(func() { touchIDSupported = was })
	f := helpertest.New(t, helpertest.SetupKeys)
	var mu sync.Mutex
	var path, team string
	factory := func(helperPath, teamID string) approver.Launcher {
		mu.Lock()
		path, team = helperPath, teamID
		mu.Unlock()
		return f.Factory()(helperPath, teamID)
	}
	a, err := Build(context.Background(), Options{Dirs: dirs(t, ""), Stat: noCLI, NewLauncher: factory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Approval.Close)
	const helperPath = "/Applications/Stand-in.app"
	session, err := a.Approval.Setup(approval.SetupRequest{
		Key: "t", HelperPath: helperPath, TeamID: approvalTeam,
		Body: approver.SetupBody{Tags: []string{"tag:a"}, TailnetID: apitest.Tailnet},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Wait(context.Background(), 0); err != nil {
		t.Fatalf("setup session: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if path != helperPath || team != approvalTeam {
		t.Errorf("the factory was asked for %q and %q, want %q and %q", path, team, helperPath, approvalTeam)
	}
}
