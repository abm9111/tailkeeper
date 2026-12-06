package tools

import (
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// The planner refuses a tag the helper's parser would refuse, so no plan is made
// that could never be approved: a tag of 64 characters passes, 65 is
// validation_failed with the sentence the other malformed tags earn.
func TestNormalizeTagsRefusesA65CharacterTag(t *testing.T) {
	longest := "tag:" + strings.Repeat("a", 64)
	got, err := normalizeTags([]string{longest})
	if err != nil || len(got) != 1 || got[0] != longest {
		t.Fatalf("normalizeTags of a 64-character tag = %v, %v, want the tag", got, err)
	}
	for _, in := range [][]string{
		{longest + "a"},
		{"tag:a", longest + "a"},
		{"tag:a," + longest + "a"},
	} {
		_, err := normalizeTags(in)
		if err == nil {
			t.Fatalf("normalizeTags(%v) = nil, want validation_failed", in)
		}
		e := tkerr.From(err)
		if e.Code != tkerr.ValidationFailed || e.Message != "tags must look like tag:name, in lowercase" {
			t.Errorf("normalizeTags(%v) = %s %q, want validation_failed with the tag sentence", in, e.Code, e.Message)
		}
	}
}
