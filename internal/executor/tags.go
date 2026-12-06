package executor

import (
	"encoding/json"
	"strconv"

	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// planTagsHint says what to do about a stored plan whose tags the helper's parser
// would refuse: make the plan again, which the planner now keeps within the same
// limits.
const planTagsHint = "make a new plan; a tag is tag: and 1 to 64 characters of a-z, 0-9 or -, a plan sets 32 tags at most, and each list of tags is sorted with no repeats"

// preImageTagsHint says what to do about a stored plan whose pre-image, the tags the
// device carries, holds a tag the helper's parser would refuse: a new plan would hold
// the same tag, so the change is made in the admin console.
const preImageTagsHint = "the device carries a tag the helper cannot read, so tailkeeper cannot approve a change to it; make the change in the admin console"

// CheckPlanTags refuses a stored device_set_tags plan whose tags the helper's
// parser would refuse (ruling C10): more than plan.MaxTags of them, one that is
// not plan.ValidTag, or a list that is not sorted with no repeats. The helper's
// parser reads two lists with these rules, the tags the step sets (args.tags) and
// the tags the device carries (pre_image), and both are checked (plan review R2-1,
// final review F2-M1). It runs before the helper is launched, so the person is not
// asked to approve a plan the helper cannot read, and the helper is not started
// only to answer that it could not read it.
//
// Only a plan whose first step is device_set_tags has tags to check; any other
// plan passes, because its arguments belong to its own tool. A plan stored
// before the cap, with a tag longer than 64 characters, stays loadable by the
// SSH route, and this check refuses it for the Touch ID route until it expires.
// The messages name the position of the tag and never repeat it: the plan file
// is not trusted text.
func CheckPlanTags(p plan.Plan) error {
	if len(p.Steps) == 0 || p.Steps[0].Tool != "device_set_tags" {
		return nil
	}
	var args struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(p.Steps[0].Args, &args); err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the plan's tags cannot be read", planTagsHint)
	}
	if len(args.Tags) > plan.MaxTags {
		return tkerr.New(tkerr.PlanInvalid,
			"the plan sets "+strconv.Itoa(len(args.Tags))+" tags, and the most it may set is "+strconv.Itoa(plan.MaxTags),
			planTagsHint)
	}
	for i, tag := range args.Tags {
		if !plan.ValidTag(tag) {
			return tkerr.New(tkerr.PlanInvalid,
				"entry "+strconv.Itoa(i+1)+" of the plan's tags is not a tag name the helper accepts",
				planTagsHint)
		}
	}
	if at := firstOutOfOrder(args.Tags); at > 0 {
		return tkerr.New(tkerr.PlanInvalid,
			"entry "+strconv.Itoa(at)+" of the plan's tags is out of order or repeats the entry before it; a list of tags is sorted with no repeats",
			planTagsHint)
	}
	return checkPreImageTags(p.Steps[0].PreImage)
}

// firstOutOfOrder returns the 1-based position of the first tag that is not after the
// one before it, or 0 for a list that is sorted with no repeats, as the helper's parser
// requires of both of its tag lists (Plan.swift tagList). Every tag has passed
// plan.ValidTag before it is asked, so each is ASCII and the byte order is the order the
// parser sorts by.
func firstOutOfOrder(tags []string) int {
	for i := 1; i < len(tags); i++ {
		if tags[i-1] >= tags[i] {
			return i + 1
		}
	}
	return 0
}

// checkPreImageTags is the same check for the step's pre-image: the tags the device
// carries today, which the planner takes from Tailscale and the helper's parser
// reads as a tag list. A pre-image that is not a list of strings, or that is missing,
// is refused too, as the parser refuses a plan with no pre_image.
func checkPreImageTags(preImage json.RawMessage) error {
	var tags []string
	if err := json.Unmarshal(preImage, &tags); err != nil {
		return tkerr.Wrap(tkerr.PlanInvalid, err, "the plan's pre-image tags cannot be read", preImageTagsHint)
	}
	if len(tags) > plan.MaxTags {
		return tkerr.New(tkerr.PlanInvalid,
			"the plan's pre-image holds "+strconv.Itoa(len(tags))+" tags, and the most the helper reads is "+strconv.Itoa(plan.MaxTags),
			preImageTagsHint)
	}
	for i, tag := range tags {
		if !plan.ValidTag(tag) {
			return tkerr.New(tkerr.PlanInvalid,
				"entry "+strconv.Itoa(i+1)+" of the plan's pre-image is not a tag name the helper accepts",
				preImageTagsHint)
		}
	}
	if at := firstOutOfOrder(tags); at > 0 {
		return tkerr.New(tkerr.PlanInvalid,
			"entry "+strconv.Itoa(at)+" of the plan's pre-image is out of order or repeats the entry before it; a list of tags is sorted with no repeats",
			planTagsHint)
	}
	return nil
}
