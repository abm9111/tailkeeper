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
const planTagsHint = "make a new plan; a tag is tag: and 1 to 64 characters of a-z, 0-9 or -, and a plan sets 32 tags at most"

// CheckPlanTags refuses a stored device_set_tags plan whose tags the helper's
// parser would refuse (ruling C10): more than plan.MaxTags of them, or one that
// is not plan.ValidTag. It runs before the helper is launched, so the person is
// not asked to approve a plan the helper cannot read.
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
	return nil
}
