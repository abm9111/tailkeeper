package tools_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

const planDevice = "nAAAA11CNTRL"

// planEnv serves one device read and gives the planner a private plans
// directory. user and tags are what the device reports today.
func planEnv(t *testing.T, user string, tags []string) (*apitest.Fake, *registry.Env, plan.Store) {
	t.Helper()
	f := apitest.New(t)
	f.Scope = "devices:core:read"
	body, err := json.Marshal(map[string]any{"id": planDevice, "nodeId": planDevice, "user": user, "tags": tags})
	if err != nil {
		t.Fatal(err)
	}
	f.JSON("GET", api.Path("device/%s", planDevice), 200, string(body))
	state := t.TempDir()
	dir := filepath.Join(state, "plans")
	loaded := &config.Loaded{
		Config: config.Config{
			Contexts: map[string]config.Context{"prod": {
				TailnetID: apitest.Tailnet,
				Credentials: config.Credentials{
					Read:  config.Provider{Provider: "env"},
					Write: &config.Provider{Provider: "exec", Command: []string{"/usr/bin/env", "--"}},
				},
			}},
			Gate: config.Gate{PlansDir: dir},
		},
		Dirs: config.Dirs{State: state},
	}
	env := &registry.Env{API: f.Client(t), Config: loaded, Context: "prod", Tailnet: apitest.Tailnet,
		Now: func() time.Time { return now }}
	return f, env, plan.Store{Dir: dir, Now: func() time.Time { return now }}
}

// setTags asks for a plan and returns its receipt.
func setTags(t *testing.T, env *registry.Env, tags ...string) registry.PlanReceipt {
	t.Helper()
	args, err := json.Marshal(map[string]any{"device": planDevice, "tags": tags})
	if err != nil {
		t.Fatal(err)
	}
	out, err := call(t, newRegistry(t), env, "device_set_tags", string(args))
	if err != nil {
		t.Fatalf("device_set_tags: %v", err)
	}
	var r registry.PlanReceipt
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	return r
}

func mustPlan(t *testing.T, st plan.Store, id string) plan.Plan {
	t.Helper()
	p, err := st.Load(id)
	if err != nil {
		t.Fatalf("load plan %s: %v", id, err)
	}
	return p
}

func wantTier(t *testing.T, p plan.Plan, want registry.Tier) {
	t.Helper()
	if p.EffectiveTier != string(want) || p.Steps[0].Tier != string(want) {
		t.Fatalf("tier = %q / step %q, want %q", p.EffectiveTier, p.Steps[0].Tier, want)
	}
}

func hasEffect(p plan.Plan, want string) bool {
	for _, e := range p.Steps[0].Effects {
		if e == want {
			return true
		}
	}
	return false
}

// A user-owned device loses its owner when it is tagged, and Tailscale cannot give
// it back: the plan is irreversible (design §5.2).
func TestTaggingAUserOwnedDeviceIsIrreversible(t *testing.T) {
	_, env, st := planEnv(t, "owner@example.com", nil)
	r := setTags(t, env, "tag:prod")
	p := mustPlan(t, st, r.PlanID)
	wantTier(t, p, registry.TierIrreversible)
	if !hasEffect(p, "identity_change") || !hasEffect(p, "access_grant") {
		t.Errorf("effects = %v, want identity_change and access_grant", p.Steps[0].Effects)
	}
	if p.RequiresSignature {
		t.Error("RequiresSignature = true, want false in this slice")
	}
	if got, want := p.Steps[0].Operations, []string{"POST /api/v2/device/" + planDevice + "/tags"}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("operations = %v, want %v", got, want)
	}
	if got, want := p.Steps[0].Scopes, []string{"devices:core"}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("scopes = %v, want %v", got, want)
	}
	pre := p.Steps[0].Precondition
	sum := sha256.Sum256([]byte(`[]`))
	if pre.Kind != "projection" || pre.Value != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("precondition = %+v, want the projection of the empty tag list", pre)
	}
	if string(p.Steps[0].PreImage) != `[]` {
		t.Errorf("pre-image = %s, want []", p.Steps[0].PreImage)
	}
	if got := p.Expires.Sub(p.Created); got != 24*time.Hour {
		t.Errorf("plan lifetime = %v, want 24h", got)
	}
	if p.Steps[0].Undo != "not_possible" {
		t.Errorf("undo = %q, want not_possible for a user-owned device", p.Steps[0].Undo)
	}
}

// Adding a tag grants access, so the plan is at least escalation.
func TestAddingATagIsEscalation(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
	r := setTags(t, env, "tag:a", "tag:b")
	p := mustPlan(t, st, r.PlanID)
	wantTier(t, p, registry.TierEscalation)
	if !hasEffect(p, "access_grant") || hasEffect(p, "identity_change") {
		t.Errorf("effects = %v, want access_grant only", p.Steps[0].Effects)
	}
	if string(p.Steps[0].PreImage) != `["tag:a"]` {
		t.Errorf("pre-image = %s, want [\"tag:a\"]", p.Steps[0].PreImage)
	}
	sum := sha256.Sum256([]byte(`["tag:a"]`))
	if got := p.Steps[0].Precondition.Value; got != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("precondition = %q, want the projection of [tag:a]", got)
	}
	if p.Steps[0].Undo != "restore_pre_image" {
		t.Errorf("undo = %q, want restore_pre_image", p.Steps[0].Undo)
	}
}

// Removing tags only narrows access, so the plan is reversible.
func TestRemovingOnlyIsReversible(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a", "tag:b"})
	r := setTags(t, env, "tag:a")
	p := mustPlan(t, st, r.PlanID)
	wantTier(t, p, registry.TierReversible)
	if !hasEffect(p, "access_revoke") || hasEffect(p, "access_grant") {
		t.Errorf("effects = %v, want access_revoke only", p.Steps[0].Effects)
	}
}

// An empty tag list would give a tagged device back to no one. Tailscale cannot
// re-own it, so the request is refused (design §5.2).
func TestEmptyTagsOnTaggedDeviceRefused(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
	_, err := call(t, newRegistry(t), env, "device_set_tags", `{"device":"`+planDevice+`","tags":[]}`)
	if code(err) != tkerr.ValidationFailed {
		t.Fatalf("err = %v, want validation_failed", err)
	}
	if entries, _ := os.ReadDir(st.Dir); len(entries) != 0 {
		t.Errorf("plans directory holds %d entries, want none: a refused request makes no plan", len(entries))
	}
}

// A retried call finds the plan it already made instead of making a second one
// (design §8.5).
func TestSameRequestReturnsSamePlan(t *testing.T) {
	_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
	first := setTags(t, env, "tag:b", "tag:a")
	second := setTags(t, env, "tag:a", "tag:b")
	if first.PlanID != second.PlanID || first.Digest != second.Digest {
		t.Fatalf("second receipt = %+v, want the first plan %s", second, first.PlanID)
	}
	entries, err := os.ReadDir(st.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("plans directory holds %d files, want 1", len(entries))
	}
}

// Building a plan reads; it never writes. The fake fails the test for any non-GET
// request, so this also proves the planner stayed inside the read guard.
func TestPlannerSendsNoWrite(t *testing.T) {
	f, env, _ := planEnv(t, "owner@example.com", nil)
	setTags(t, env, "tag:prod")
	for _, r := range f.Requests() {
		if r.Method != "GET" {
			t.Errorf("planner sent %s %s, want only GET", r.Method, r.Path)
		}
	}
	if len(f.Writes()) != 0 {
		t.Errorf("planner made %d tag writes, want 0", len(f.Writes()))
	}
}

// The receipt goes to an approver: it must carry no credential-shaped text.
func TestReceiptHasNoCredentialShape(t *testing.T) {
	_, env, _ := planEnv(t, "owner@example.com", nil)
	b, err := json.Marshal(setTags(t, env, "tag:prod"))
	if err != nil {
		t.Fatal(err)
	}
	absent(t, string(b), "secret", "password", "tskey-", "Bearer", "client_id")
	if strings.Contains(strings.ToLower(string(b)), "credential") {
		t.Errorf("receipt names a credential: %s", b)
	}
}

// A malformed plan ID is refused without reading a path.
func TestPlanStatusRefusesAMalformedID(t *testing.T) {
	_, env, _ := planEnv(t, "owner@example.com", nil)
	_, err := call(t, newRegistry(t), env, "plan_status", `{"planId":"../../etc/passwd"}`)
	if code(err) != tkerr.PlanInvalid {
		t.Fatalf("err = %v, want plan_invalid", err)
	}
}

// A device with no user is still not owned by the tag set: tagging it is an
// irreversible identity change, not an escalation.
func TestAnUntaggedDeviceIsUserOwnedEvenWithNoUser(t *testing.T) {
	_, env, st := planEnv(t, "", nil)
	r := setTags(t, env, "tag:prod")
	p := mustPlan(t, st, r.PlanID)
	wantTier(t, p, registry.TierIrreversible)
	if !hasEffect(p, "identity_change") {
		t.Errorf("effects = %v, want identity_change", p.Steps[0].Effects)
	}
	if p.Steps[0].Undo != "not_possible" {
		t.Errorf("undo = %q, want not_possible", p.Steps[0].Undo)
	}
}

// A tag is not a free field: uppercase, spaces, dots and text outside ASCII never
// reach a plan.
func TestHostileTagStringsAreRefusedBeforeAPlan(t *testing.T) {
	for _, tag := range []string{"tag:A", "tag:a b", "tag:..", "tag:ü", "tag:a,b", "tag:"} {
		t.Run(tag, func(t *testing.T) {
			_, env, st := planEnv(t, "tagged-devices", []string{"tag:a"})
			in, err := json.Marshal(map[string]any{"device": planDevice, "tags": []string{tag}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = call(t, newRegistry(t), env, "device_set_tags", string(in))
			if code(err) != tkerr.ValidationFailed {
				t.Fatalf("err = %v, want validation_failed", err)
			}
			if entries, _ := os.ReadDir(st.Dir); len(entries) != 0 {
				t.Errorf("plans directory holds %d entries, want none", len(entries))
			}
		})
	}
	// A context with no write credential refuses the request before a plan exists,
	// so even a valid tag never reaches the read or the plan store.
	_, env, _ := planEnv(t, "tagged-devices", []string{"tag:a"})
	cctx := env.Config.Config.Contexts["prod"]
	cctx.Credentials.Write = nil
	env.Config.Config.Contexts["prod"] = cctx
	in, err := json.Marshal(map[string]any{"device": planDevice, "tags": []string{"tag:prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, newRegistry(t), env, "device_set_tags", string(in)); code(err) != tkerr.CredentialClassDisabled {
		t.Fatalf("no write credential = %v, want credential_class_disabled", err)
	}
}

// A plan whose context has no write credential could never run, so the planner
// answers credential_class_disabled instead of making one.
func TestPlannerRefusesWithoutAWriteCredential(t *testing.T) {
	_, env, st := planEnv(t, "owner@example.com", nil)
	cctx := env.Config.Config.Contexts["prod"]
	cctx.Credentials.Write = nil
	env.Config.Config.Contexts["prod"] = cctx
	in, err := json.Marshal(map[string]any{"device": planDevice, "tags": []string{"tag:prod"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = call(t, newRegistry(t), env, "device_set_tags", string(in))
	if code(err) != tkerr.CredentialClassDisabled {
		t.Fatalf("err = %v, want credential_class_disabled", err)
	}
	if entries, _ := os.ReadDir(st.Dir); len(entries) != 0 {
		t.Errorf("plans directory holds %d entries, want none", len(entries))
	}
}

// plan_status reads the result persisted beside the plan, not an approval or a
// result that a plan file might carry.
func TestPlanStatusReadsThePersistedResult(t *testing.T) {
	for _, status := range []string{"applied", "failed", "outcome_unknown"} {
		t.Run(status, func(t *testing.T) {
			_, env, st := planEnv(t, "owner@example.com", nil)
			r := setTags(t, env, "tag:prod")
			if err := st.SaveResult(r.PlanID, []plan.Result{{Step: 0, Status: status, HTTPStatus: 200}}); err != nil {
				t.Fatal(err)
			}
			out, err := call(t, newRegistry(t), env, "plan_status", `{"planId":"`+r.PlanID+`"}`)
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Status string `json:"status"`
			}
			if err := json.Unmarshal([]byte(out), &got); err != nil || got.Status != status {
				t.Fatalf("status = %q, %v, want %s", got.Status, err, status)
			}
		})
	}
}
