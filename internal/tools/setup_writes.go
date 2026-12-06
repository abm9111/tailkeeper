package tools

import (
	"context"
	"fmt"

	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// maxSetupTags is how many tags one setup names: the helper's setup frame takes 1 to 16.
const maxSetupTags = 16

// SetupWritesInput asks for the Touch ID approver to be set up, or for how a setup stands.
// It has no Check method: registry.Checker would clash with the Check field, so the tags are
// checked in setupWrites.
type SetupWritesInput struct {
	Tags  []string `json:"tags,omitempty" jsonschema:"the tags tailkeeper may manage, each tag:name in lowercase, 1 to 16; the policy's tagOwners must let tag:tailkeeper own every one of them"`
	Check bool     `json:"check,omitempty" jsonschema:"only report the state of a setup that is running or has finished; start nothing"`
}

// SetupWritesOutput says how the setup stands.
type SetupWritesOutput struct {
	Status          string   `json:"status" jsonschema:"setup_pending or configured"`
	Tags            []string `json:"tags,omitempty"`
	Message         string   `json:"message"`
	RestartRequired bool     `json:"restartRequired,omitempty"`
}

// normalizeSetupTags is cleanTags and the limits of a setup: 1 to maxSetupTags tags.
func normalizeSetupTags(tags []string) ([]string, error) {
	out, err := cleanTags(tags)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 || len(out) > maxSetupTags {
		return nil, validationf(fmt.Sprintf("name 1 to %d tags, each tag:name in lowercase", maxSetupTags))
	}
	return out, nil
}

func setupWrites(ctx context.Context, env *registry.Env, in SetupWritesInput) (SetupWritesOutput, error) {
	if env.SetupWrites == nil {
		return SetupWritesOutput{}, tkerr.New(tkerr.Internal, "this surface cannot set up writes", "run setup_writes from the MCP server on the Mac that has the helper")
	}
	req := registry.SetupWritesRequest{Check: in.Check}
	if !in.Check {
		tags, err := normalizeSetupTags(in.Tags)
		if err != nil {
			return SetupWritesOutput{}, err
		}
		req.Tags = tags
	}
	res, err := env.SetupWrites(ctx, req)
	if err != nil {
		return SetupWritesOutput{}, err
	}
	return SetupWritesOutput(res), nil
}

// setupTools are the tools that set this machine up. They change its configuration and not
// the tailnet, so they are read tools of the core and full profiles that are never annotated
// as reads (registry.Meta.Setup).
func setupTools() []registry.Tool {
	m := withOps(readMeta("setup_writes", "setup", "writes",
		"Set up the Touch ID approver on this Mac: checks the policy and opens the helper's setup window. Over MCP it returns setup_pending; call again with check to see how it ended. On the command line it waits until setup ends.",
		aclScopes...),
		"GET /tailnet/{tailnet}/acl")
	m.CoreOnly, m.Setup = true, true
	m.Notes = "macOS only. Changes this machine's configuration (the user configuration's gate.approver) and nothing in the tailnet. " +
		"The owner finishes the setup in the helper's window: the write client's ID and secret are pasted there and never come to this conversation. " +
		"When the status is configured, restart the MCP server so the write tools appear."
	return []registry.Tool{registry.Define(m, setupWrites)}
}
