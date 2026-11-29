package apitest

import (
	"context"
	"net/http"
	"testing"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/creds"
)

const tagDevice = "nAAAA11CNTRL"

func tagWriter(t *testing.T, f *Fake) *api.Writer {
	t.Helper()
	w, err := api.NewWriter(context.Background(), Tailnet,
		creds.Write{Kind: creds.KindOAuth, ClientID: ClientID, ClientSecret: creds.NewSecret(ClientSecret), Provider: "exec"},
		[]string{"devices:core"}, nil, []string{"POST " + api.Path("device/%s/tags", tagDevice)},
		api.Options{BaseURL: f.URL()})
	if err != nil {
		t.Fatalf("api.NewWriter: %v", err)
	}
	return w
}

// A tag write needs devices:core as a scope of its own: devices:core:read does
// not permit it, and the fake refuses it before changing anything.
func TestFakeRefusesTagsWithoutDevicesCore(t *testing.T) {
	f := New(t)
	f.SetDevice(tagDevice, []string{"tag:old"})
	w := tagWriter(t, f)
	status, err := w.SetDeviceTags(context.Background(), tagDevice, []string{"tag:new"})
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, err = %v; want 403", status, err)
	}
	if err == nil {
		t.Fatal("a refused write returned no error")
	}
	tags, err := w.DeviceTags(context.Background(), tagDevice)
	if err != nil || len(tags) != 1 || tags[0] != "tag:old" {
		t.Fatalf("tags after a refused write = %q, %v; want tag:old untouched", tags, err)
	}
	writes := f.Writes()
	if len(writes) != 1 {
		t.Fatalf("%d write calls recorded, want 1", len(writes))
	}
	if writes[0].Method != http.MethodPost || writes[0].Path != api.Path("device/%s/tags", tagDevice) ||
		writes[0].Scope != "devices:core:read dns:read" ||
		len(writes[0].Tags) != 1 || writes[0].Tags[0] != "tag:new" {
		t.Errorf("write call = %+v", writes[0])
	}
	f.Scope = "devices:core"
	w2 := tagWriter(t, f)
	status, err = w2.SetDeviceTags(context.Background(), tagDevice, []string{"tag:new"})
	if err != nil || status != http.StatusOK {
		t.Fatalf("with devices:core: status = %d, err = %v", status, err)
	}
	tags, err = w2.DeviceTags(context.Background(), tagDevice)
	if err != nil || len(tags) != 1 || tags[0] != "tag:new" {
		t.Fatalf("tags after the write = %q, %v; want tag:new", tags, err)
	}
}
