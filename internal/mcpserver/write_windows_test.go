//go:build windows

package mcpserver

import (
	"context"
	"strings"
	"testing"
)

// Windows has no private plan files and no ssh-keygen in this slice, so the server
// advertises neither a write tool nor plan control, whatever the credential
// configuration says.
func TestWindowsAdvertisesNoWriteOrPlanTools(t *testing.T) {
	a := writeEnabledApp(t)
	addWriteProbe(t, a)
	for _, profile := range []string{"core", "full"} {
		cs := connect(t, a, Options{Profile: profile})
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range res.Tools {
			if tool.Name == "zz_write_probe" || strings.HasPrefix(tool.Name, "plan_") || tool.Name == "device_set_tags" {
				t.Errorf("the %s profile advertises %s on Windows", profile, tool.Name)
			}
		}
	}
	cs := connect(t, a, Options{Profile: "full"})
	res := callTool(t, cs, "plan_status", map[string]any{"planId": "0123456789ab"})
	if !res.IsError || !strings.Contains(text(res, 0), "Windows") {
		t.Fatalf("plan_status on Windows = %v, want tool_hidden naming Windows", text(res, 0))
	}
}
