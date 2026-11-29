package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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

// A write client never follows a redirect: the bearer is attached by the
// transport, so a followed redirect would carry it to whatever host the answer
// names. The redirect is reported, not chased.
func TestWriterDoesNotFollowARedirect(t *testing.T) {
	// A writer with no scopes is refused before the redirect can matter.
	if _, err := api.NewWriter(context.Background(), apitest.Tailnet,
		creds.Write{Kind: creds.KindOAuth, ClientID: apitest.ClientID, ClientSecret: creds.NewSecret(apitest.ClientSecret), Provider: "exec"},
		nil, nil, nil, api.Options{BaseURL: "https://api.example.test", Retries: -1}); err == nil {
		t.Fatal("NewWriter accepted a plan with no scopes")
	}
	f := apitest.New(t)
	f.Scope = "devices:core"
	devicePath := api.Path("device/%s", writerDevice)
	f.Raw(http.MethodGet, devicePath, http.StatusFound, "", map[string]string{"Location": "/api/v2/elsewhere"})
	f.Handle(http.MethodGet, "/api/v2/elsewhere", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	w := newWriter(t, f, []string{"devices:core"}, nil, nil)
	if _, err := w.DeviceTags(context.Background(), writerDevice); err == nil {
		t.Fatal("a 302 was accepted as a tag read")
	}
	requests := f.Requests()
	if len(requests) != 1 || requests[0].Path != devicePath {
		t.Errorf("requests = %+v, want exactly the one GET and no followed redirect", requests)
	}
}

// A redirect on the token endpoint is refused with its reason: the client secret
// rides in the request body, and following a 307 would resend it to whatever host
// the answer names. The refusal is an upstream failure that names the redirect, not
// a rejected client and not a timeout, and the redirect target is never asked.
func TestWriterTokenRequestDoesNotFollowARedirect(t *testing.T) {
	var tokens, redirected atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		tokens.Add(1)
		if got := r.PostFormValue("client_secret"); got != apitest.ClientSecret {
			t.Errorf("the token request carried no client secret, so the test proves nothing")
		}
		http.Redirect(w, r, "/api/v2/elsewhere", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/api/v2/elsewhere", func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"test-access-token","token_type":"Bearer"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	w, err := api.NewWriter(context.Background(), apitest.Tailnet,
		creds.Write{Kind: creds.KindOAuth, ClientID: apitest.ClientID, ClientSecret: creds.NewSecret(apitest.ClientSecret), Provider: "exec"},
		[]string{"devices:core"}, nil, nil,
		api.Options{BaseURL: srv.URL, Retries: -1, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatalf("api.NewWriter: %v", err)
	}
	_, err = w.DeviceTags(context.Background(), writerDevice)
	if err == nil {
		t.Fatal("a redirect on the token endpoint was accepted")
	}
	e, ok := tkerr.As(err)
	if !ok || e.Code != tkerr.UpstreamUnavailable {
		t.Fatalf("err = %v, want upstream_unavailable: a refused redirect is not a rejected client or a lost token", err)
	}
	message := strings.ToLower(e.Message)
	for _, want := range []string{"token endpoint", "redirect", "does not follow"} {
		if !strings.Contains(message, want) {
			t.Errorf("message = %q, want it to mention %q", e.Message, want)
		}
	}
	if got := tokens.Load(); got != 1 {
		t.Errorf("the token endpoint was asked %d times, want 1", got)
	}
	if got := redirected.Load(); got != 0 {
		t.Errorf("the client secret was resent to the redirect target %d times", got)
	}
}
