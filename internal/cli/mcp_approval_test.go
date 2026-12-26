package cli

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abm9111/tailkeeper/internal/approval"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// closedPlanID is the made-up plan the closed service is asked about.
const closedPlanID = "0123456789ab"

// However the MCP session ends, the approval service is closed before the command returns: the
// client may go away with the serving context still running (it closes standard input), and a
// window still open then is cancelled rather than left for the helper's own bound.
func TestMCPCommandClosesTheApprovalServiceWhenTheSessionEnds(t *testing.T) {
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	for name, c := range map[string]struct {
		ctx    context.Context
		served error
	}{
		"the client closes standard input": {context.Background(), io.EOF},
		"a signal ends the server":         {cancelled, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			svc := approval.New(approval.Options{})
			t.Cleanup(svc.Close)
			h.app.Approval = svc
			h.r.ServeMCP = func(context.Context, *mcp.Server) error { return c.served }
			if code := h.r.Run(c.ctx, []string{"mcp"}); code != 0 {
				t.Fatalf("exit %d: %s", code, h.err)
			}
			_, err := svc.Approve(approval.ApproveRequest{Key: closedPlanID}, nil)
			if e, ok := tkerr.As(err); !ok || e.Code != tkerr.Internal || !strings.Contains(e.Message, "closed") {
				t.Errorf("Approve after the command returned = %v, want internal_error saying the service is closed", err)
			}
		})
	}
}
