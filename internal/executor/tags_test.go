package executor_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/executor"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// tagPlanWith is a plan whose first step runs tool with the given raw arguments and
// whose pre-image is an empty tag list.
func tagPlanWith(tool string, args string) plan.Plan {
	return plan.Plan{
		Version: plan.Version,
		ID:      "0123456789ab",
		Steps:   []plan.Step{{Tool: tool, Args: json.RawMessage(args), PreImage: json.RawMessage(`[]`)}},
	}
}

// tagPlanWithPreImage is a device_set_tags plan that sets no tags and whose pre-image,
// the tags the device carries today, is the given raw JSON.
func tagPlanWithPreImage(preImage string) plan.Plan {
	p := tagPlanWith("device_set_tags", `{"device":"nAAAA11CNTRL","tags":[]}`)
	p.Steps[0].PreImage = json.RawMessage(preImage)
	return p
}

// tagArgs is the canonical arguments of a device_set_tags step that sets tags.
func tagArgs(t *testing.T, tags []string) string {
	t.Helper()
	data, err := plan.Canonical(struct {
		Device string   `json:"device"`
		Tags   []string `json:"tags"`
	}{Device: "nAAAA11CNTRL", Tags: tags})
	if err != nil {
		t.Fatalf("encode the arguments: %v", err)
	}
	return string(data)
}

// A stored plan reaches the helper only with tags the helper's own parser keeps:
// the longest allowed tag and the largest allowed set pass, one more of either is
// plan_invalid, and the message never repeats a tag.
func TestCheckPlanTagsRefusesALongTagAndTooManyTags(t *testing.T) {
	edge := "tag:" + strings.Repeat("a", plan.MaxTagName)
	many := func(count int) []string {
		tags := make([]string, 0, count)
		for i := 0; i < count; i++ {
			tags = append(tags, "tag:t"+string(rune('a'+i/26))+string(rune('a'+i%26)))
		}
		return tags
	}
	for _, c := range []struct {
		name string
		args string
		want bool
	}{
		{"a tag of 64 characters", tagArgs(t, []string{edge}), true},
		{"a tag of 65 characters", tagArgs(t, []string{edge + "a"}), false},
		{"32 tags", tagArgs(t, many(plan.MaxTags)), true},
		{"33 tags", tagArgs(t, many(plan.MaxTags+1)), false},
		{"an empty set", tagArgs(t, []string{}), true},
		{"upper case", tagArgs(t, []string{"tag:A"}), false},
		{"underscore", tagArgs(t, []string{"tag:ci_bot"}), false},
		{"no prefix", tagArgs(t, []string{"ci-bot"}), false},
		{"an empty name", tagArgs(t, []string{"tag:"}), false},
		{"one bad tag after good ones", tagArgs(t, []string{"tag:a", "tag:b", "tag:" + strings.Repeat("c", 70)}), false},
		{"tags that are not strings", `{"device":"nAAAA11CNTRL","tags":[1]}`, false},
		{"arguments that are not an object", `[]`, false},
		{"arguments that are not JSON", `{`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := executor.CheckPlanTags(tagPlanWith("device_set_tags", c.args))
			if c.want {
				if err != nil {
					t.Fatalf("CheckPlanTags = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckPlanTags = nil, want plan_invalid")
			}
			e := tkerr.From(err)
			if e.Code != tkerr.PlanInvalid {
				t.Fatalf("code = %s, want plan_invalid", e.Code)
			}
			if e.Hint == "" || strings.Contains(e.Message, "aaaa") || strings.Contains(e.Message, "tag:") {
				t.Errorf("message %q and hint %q: want a hint, and no tag text in the message", e.Message, e.Hint)
			}
		})
	}
}

// Only a device_set_tags step has tags to check: another tool's arguments are its
// own, and a plan with no step has nothing for this check to refuse.
func TestCheckPlanTagsIgnoresOtherTools(t *testing.T) {
	long := tagArgs(t, []string{"tag:" + strings.Repeat("a", 65)})
	for _, tool := range []string{"device_authorize", "acl_set", ""} {
		if err := executor.CheckPlanTags(tagPlanWith(tool, long)); err != nil {
			t.Errorf("CheckPlanTags of tool %q = %v, want nil", tool, err)
		}
	}
	if err := executor.CheckPlanTags(tagPlanWith("device_authorize", `{`)); err != nil {
		t.Errorf("CheckPlanTags of arguments another tool owns = %v, want nil", err)
	}
	if err := executor.CheckPlanTags(plan.Plan{Version: plan.Version, ID: "0123456789ab"}); err != nil {
		t.Errorf("CheckPlanTags of a plan with no step = %v, want nil", err)
	}
}

// The helper's parser reads the plan's pre-image, the tags the device carries today,
// with the rules it reads the tags the plan sets: a device that carries a tag longer
// than the cap has no plan the helper could parse, so the stored-plan check refuses
// that plan before the helper is launched. The edges pass, and the message never
// repeats a tag.
func TestCheckPlanTagsRefusesALongPreImageTag(t *testing.T) {
	preImage := func(t *testing.T, tags []string) string {
		t.Helper()
		data, err := plan.Canonical(tags)
		if err != nil {
			t.Fatalf("encode the pre-image: %v", err)
		}
		return string(data)
	}
	edge := "tag:" + strings.Repeat("a", plan.MaxTagName)
	many := func(count int) []string {
		tags := make([]string, 0, count)
		for i := 0; i < count; i++ {
			tags = append(tags, "tag:t"+string(rune('a'+i/26))+string(rune('a'+i%26)))
		}
		return tags
	}
	for _, c := range []struct {
		name     string
		preImage string
		want     bool
	}{
		{"a tag of 64 characters", preImage(t, []string{"tag:a", edge}), true},
		{"a tag of 65 characters", preImage(t, []string{"tag:a", edge + "a"}), false},
		{"32 tags", preImage(t, many(plan.MaxTags)), true},
		{"33 tags", preImage(t, many(plan.MaxTags+1)), false},
		{"an empty pre-image", `[]`, true},
		{"upper case", preImage(t, []string{"tag:A"}), false},
		{"no prefix", preImage(t, []string{"ci-bot"}), false},
		{"tags that are not strings", `[1]`, false},
		{"a pre-image that is not a list", `{}`, false},
		{"a pre-image that is not JSON", `[`, false},
		{"a pre-image that is missing", ``, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := executor.CheckPlanTags(tagPlanWithPreImage(c.preImage))
			if c.want {
				if err != nil {
					t.Fatalf("CheckPlanTags = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckPlanTags = nil, want plan_invalid")
			}
			e := tkerr.From(err)
			if e.Code != tkerr.PlanInvalid {
				t.Fatalf("code = %s, want plan_invalid", e.Code)
			}
			if e.Hint == "" || strings.Contains(e.Message, "aaaa") || strings.Contains(e.Message, "tag:") {
				t.Errorf("message %q and hint %q: want a hint, and no tag text in the message", e.Message, e.Hint)
			}
		})
	}
}
