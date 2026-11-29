package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/api/apitest"
	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

const writerDevice = "nAAAA11CNTRL"

func newWriter(t *testing.T, f *apitest.Fake, scopes, tags, allowed []string) *api.Writer {
	t.Helper()
	w, err := api.NewWriter(context.Background(), apitest.Tailnet,
		creds.Write{Kind: creds.KindOAuth, ClientID: apitest.ClientID, ClientSecret: creds.NewSecret(apitest.ClientSecret), Provider: "exec"},
		scopes, tags, allowed,
		api.Options{BaseURL: f.URL(), Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatalf("api.NewWriter: %v", err)
	}
	return w
}

func tagPath(deviceID string) string { return api.Path("device/%s/tags", deviceID) }

// A write is sent once, whatever the answer: a 503 may have landed, and the plan
// reports outcome_unknown rather than trying again.
func TestWriterNeverRetriesAPost(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(writerDevice, []string{"tag:old"})
	f.JSON("POST", tagPath(writerDevice), http.StatusServiceUnavailable, `{"message":"temporarily unavailable"}`)
	w := newWriter(t, f, []string{"devices:core"}, nil, []string{"POST " + tagPath(writerDevice)})
	status, err := w.SetDeviceTags(context.Background(), writerDevice, []string{"tag:new"})
	if err == nil {
		t.Fatal("a 503 was not reported")
	}
	if e, ok := tkerr.As(err); !ok || e.Code != tkerr.UpstreamUnavailable {
		t.Errorf("err = %v, want upstream_unavailable", err)
	}
	if status != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", status, http.StatusServiceUnavailable)
	}
	if n := len(f.Writes()); n != 1 {
		t.Errorf("%d tag writes, want exactly 1: a write is never retried", n)
	}
}

// The token request carries the plan's scopes and tags (§7.4), so the token a
// child holds is useful only for that plan's operations.
func TestWriterTokenRequestCarriesScopeAndTags(t *testing.T) {
	f := apitest.New(t)
	f.Scope = "devices:core"
	f.SetDevice(writerDevice, nil)
	w := newWriter(t, f, []string{"devices:core", "devices:core:read"}, []string{"tag:tailkeeper", "tag:prod"}, nil)
	if _, err := w.DeviceTags(context.Background(), writerDevice); err != nil {
		t.Fatalf("DeviceTags: %v", err)
	}
	form := f.TokenForm()
	if got, want := form.Get("scope"), "devices:core devices:core:read"; got != want {
		t.Errorf("token request scope = %q, want %q", got, want)
	}
	if got, want := form.Get("tags"), "tag:tailkeeper tag:prod"; got != want {
		t.Errorf("token request tags = %q, want %q", got, want)
	}
	if got := form.Get("grant_type"); got != "client_credentials" {
		t.Errorf("token request grant_type = %q, want client_credentials", got)
	}
}
