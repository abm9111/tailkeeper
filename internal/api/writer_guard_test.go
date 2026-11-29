package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/tkerr"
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

func newGuardedWriter(t *testing.T, rec *recordingTransport, scopes, allowed []string) *Writer {
	t.Helper()
	w, err := NewWriter(context.Background(), "T1234CNTRL",
		creds.Write{Kind: creds.KindOAuth, ClientID: "test-client-id", ClientSecret: creds.NewSecret("test-client-secret")},
		scopes, nil, allowed, Options{BaseURL: "https://api.example.test", Transport: rec, Retries: -1})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	return w
}

// The guard is installed by NewWriter, not only reachable as a bare writeGuard. An
// operation the plan did not list never reaches the transport.
func TestWriterThroughNewWriterRefusesAnUnlistedPost(t *testing.T) {
	// The writer itself refuses a plan with no scopes: without that check there
	// would be a token request that cannot be narrowed to the plan.
	if _, err := NewWriter(context.Background(), "T1234CNTRL",
		creds.Write{Kind: creds.KindOAuth, ClientID: "test-client-id", ClientSecret: creds.NewSecret("test-client-secret")},
		nil, nil, nil, Options{BaseURL: "https://api.example.test", Retries: -1}); err == nil {
		t.Fatal("NewWriter accepted a plan with no scopes")
	}
	rec := &recordingTransport{}
	w := newGuardedWriter(t, rec, []string{"devices:core"}, []string{"POST " + Path("device/%s/tags", "nAAAA11CNTRL")})
	_, err := w.do(context.Background(), http.MethodPost, w.base.String()+Path("device/%s/tags", "nBBBB22CNTRL"),
		[]byte(`{"tags":["tag:test"]}`), "application/json", "application/json", func(io.Reader, *http.Response) error { return nil })
	if err == nil {
		t.Fatal("an unlisted POST was sent")
	}
	if e := tkerr.From(err); e == nil || e.Code != tkerr.Internal {
		t.Errorf("err = %v, want an internal refusal reported as a tailkeeper bug", err)
	}
	if len(rec.sent) != 0 {
		t.Errorf("the unlisted POST reached the transport: %v", rec.sent)
	}
}

// A plan names at least one scope; a writer with none would ask for a token it
// cannot narrow to the plan.
func TestNewWriterRefusesNoScopes(t *testing.T) {
	_, err := NewWriter(context.Background(), "T1234CNTRL",
		creds.Write{Kind: creds.KindOAuth, ClientID: "test-client-id", ClientSecret: creds.NewSecret("test-client-secret")},
		nil, nil, nil, Options{BaseURL: "https://api.example.test", Retries: -1})
	if e := tkerr.From(err); e == nil || e.Code != tkerr.Internal {
		t.Fatalf("NewWriter with no scopes = %v, want an internal refusal", err)
	}
}
