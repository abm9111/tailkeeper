package plan

import "strings"

// The two limits on the tags of a device_set_tags plan (ruling C10). They are the
// planner's, the stored-plan check's and the Touch ID helper's: Go's ValidTag
// and the helper's parser (Swift's isTag) agree on them, and two corpus plans
// pin the edges.
const (
	// MaxTags is the most tags one plan may set.
	MaxTags = 32
	// MaxTagName is the longest tag name, the part after "tag:". 64 is not
	// Tailscale's own limit on a tag: it is the length the setup window and the
	// approval popup accept, so a tag the helper could not show or pin is never
	// planned.
	MaxTagName = 64
)

// ValidTag reports whether tag is "tag:" followed by 1 to MaxTagName characters
// of a-z, 0-9 or -. Nothing else is a tag: no upper case, no underscore, no dot,
// no space and no byte outside ASCII.
func ValidTag(tag string) bool {
	name, found := strings.CutPrefix(tag, "tag:")
	if !found || len(name) < 1 || len(name) > MaxTagName {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
