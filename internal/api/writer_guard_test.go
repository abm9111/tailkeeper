package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/creds"
)

// The read client keeps the guard it had: it sends GET, and POST to its own
// tailnet's validate path, whatever a plan's writer is allowed to send.
func TestReadClientGuardUnchanged(t *testing.T) {
	const deviceID = "nAAAA11CNTRL"
	for _, cred := range []creds.Read{
		{Kind: creds.KindOAuth, ClientID: "test-client-id", ClientSecret: creds.NewSecret("test-client-secret")},
		{Kind: creds.KindAPIKey, APIKey: creds.NewSecret("test-api-key")},
		{Kind: creds.KindFederated, ClientID: "test-fed-client-id", IDToken: func(context.Context) (string, error) { return "test-id-token", nil }},
	} {
		s := &scripted{}
		c, err := New(context.Background(), "T1234CNTRL", cred, Options{BaseURL: "https://api.example.test", Transport: s, Retries: -1})
		if err != nil {
			t.Fatal(err)
		}
		noop := func(io.Reader, *http.Response) error { return nil }
		err = c.do(context.Background(), http.MethodPost, "https://api.example.test"+Path("device/%s/tags", deviceID),
			[]byte(`{"tags":["tag:test"]}`), "application/json", "application/json", false, noop)
		if err == nil || !strings.Contains(err.Error(), "refuses") {
			t.Errorf("kind %v: the read client sent POST device tags: err = %v", cred.Kind, err)
		}
		for _, r := range s.seen {
			if strings.Contains(r, "/device/") {
				t.Errorf("kind %v: %q reached the transport", cred.Kind, r)
			}
		}
	}
}

// The write guard allows GET and exactly the operations the plan listed: a bug
// elsewhere cannot widen what the child sends.
func TestWriterGuardAllowsOnlyListedOperations(t *testing.T) {
	const deviceID = "nAAAA11CNTRL"
	rec := &recordingTransport{}
	g := &writeGuard{next: rec, allowed: map[string]bool{
		"POST " + Path("device/%s/tags", deviceID): true,
	}}
	for _, c := range []struct {
		method, path string
		allowed      bool
	}{
		{http.MethodGet, Path("device/%s", deviceID), true},
		{http.MethodPost, Path("device/%s/tags", deviceID), true},
		{http.MethodPost, Path("device/%s/tags", "nBBBB22CNTRL"), false},
		{http.MethodPut, Path("device/%s/tags", deviceID), false},
		{http.MethodDelete, Path("device/%s", deviceID), false},
		{http.MethodPatch, Path("device/%s", deviceID), false},
	} {
		req, err := http.NewRequest(c.method, "https://api.example.test"+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		before := len(rec.sent)
		resp, err := g.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if sent := len(rec.sent) > before; sent != c.allowed || (err == nil) != c.allowed {
			t.Errorf("%s %s: sent %v, err %v", c.method, c.path, sent, err)
		}
		if !c.allowed && (err == nil || !strings.Contains(err.Error(), "refuses")) {
			t.Errorf("%s %s: err = %v", c.method, c.path, err)
		}
	}
}
