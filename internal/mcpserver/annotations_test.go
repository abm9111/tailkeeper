package mcpserver

import (
	"testing"

	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/tools"
)

// Every tool the server advertises says it reads only, changes nothing, destroys
// nothing and gives the same answer to the same call; the write tools and the setup tool
// say what they are instead.
func TestEveryToolIsAdvertisedReadOnlyIdempotentAndNotDestructive(t *testing.T) {
	reg := registry.New()
	tools.Register(reg)
	for _, tl := range reg.All() {
		d, err := Describe(tl)
		if err != nil {
			t.Fatal(err)
		}
		a := d.Annotations
		if a == nil || a.DestructiveHint == nil || a.OpenWorldHint == nil {
			t.Errorf("%s: annotations %+v", tl.Meta.Name, a)
			continue
		}
		if tl.Meta.Setup {
			// A setup tool reads the policy and changes this machine's configuration: it is
			// no read and not idempotent, and it destroys and reaches nothing.
			if a.ReadOnlyHint || a.IdempotentHint || *a.DestructiveHint || *a.OpenWorldHint {
				t.Errorf("%s: setup annotations %+v, want readOnly false, idempotent false, destructive false, openWorld false", tl.Meta.Name, a)
			}
			continue
		}
		if registry.IsWriteTier(tl.Meta.Tier) {
			destructive := tl.Meta.Tier == registry.TierEscalation || tl.Meta.Tier == registry.TierIrreversible
			if a.ReadOnlyHint || a.IdempotentHint || *a.DestructiveHint != destructive {
				t.Errorf("%s: write annotations %+v, want readOnly false, idempotent false, destructive %v", tl.Meta.Name, a, destructive)
			}
			continue
		}
		if !a.ReadOnlyHint || !a.IdempotentHint || *a.DestructiveHint {
			t.Errorf("%s: annotations %+v", tl.Meta.Name, a)
		}
	}
}
