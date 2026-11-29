// Package apitest is a fake Tailscale API for tests. It serves the OAuth token
// endpoint, requires the bearer token it issued, records every request, and
// answers registered routes. It contains no credential-shaped strings.
package apitest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api"
	"github.com/abm9111/tailkeeper/internal/creds"
)

// Fixed test identities. They are deliberately not shaped like real keys.
const (
	ClientID     = "test-client-id"
	ClientSecret = "test-client-secret"
	AccessToken  = "test-access-token"
	Tailnet      = "T1234CNTRL"
	// FedClientID is the federated identity the token-exchange route accepts.
	FedClientID = "test-fed-client-id"
)

// Request is one recorded request.
type Request struct {
	Method      string
	Path        string // escaped path, e.g. /api/v2/tailnet/T1234CNTRL/devices
	Query       url.Values
	Auth        string
	Accept      string
	AcceptSent  bool // the request carried an Accept header, empty or not
	ContentType string
	IfNoneMatch string
	Body        []byte
}

// ValidatePath is the only read-side path tailkeeper may send a request other than
// GET to: policy validation, which never changes the policy.
const ValidatePath = "/api/v2/tailnet/" + Tailnet + "/acl/validate"

// WriteCall is one tag write the fake saw: the request a plan's child sent, and
// the scope of the token that carried it. Tags is the body's list, decoded, so a
// test asserts what was asked for without parsing the body again.
type WriteCall struct {
	Method string
	Path   string
	Body   []byte
	Scope  string
	Tags   []string
}

// Fake is a running fake API server.
type Fake struct {
	Server *httptest.Server
	// Scope is returned in the token response's "scope" field.
	Scope string
	// ExpiresIn is the token lifetime in seconds the OAuth token route grants; 0
	// grants an hour.
	ExpiresIn int
	// NumberTokens makes the OAuth token route issue AccessToken-1, AccessToken-2,
	// ... in turn; API routes then accept only the newest.
	NumberTokens bool

	t           testing.TB
	mu          sync.Mutex
	requests    []Request
	routes      map[string]http.HandlerFunc
	fallback    http.HandlerFunc // answers a path no route handles; nil answers 404
	tokens      int
	latest      string              // the newest numbered token
	tokenScopes map[string]string   // access token -> the scope it was issued with
	tokenForm   url.Values          // the form of the last token request
	deviceTags  map[string][]string // device ID -> its tags
	writes      []WriteCall
	idToken     string // the identity token the exchange accepts; "" accepts none
	failures    []int  // statuses the next exchanges return, in order
	exchanges   int
	// permitProbe lets validate POSTs through whose content type and body disagree.
	// Only the probe harness sends such requests, on purpose (PermitProbeRequests).
	permitProbe bool
}

// maxRequestBody caps the request body the fake records. A body over the cap fails the
// test instead of being cut, so a truncated body can never stand in for the exact
// bytes a test compares.
const maxRequestBody = 16 << 20

// PermitProbeRequests lets the fake accept validate POSTs whose content type and
// body disagree (an array sent as HuJSON, an empty body, a byte order mark). The
// probe harness sends them on purpose, to see what the real API does with them. The
// callers allowed today are the tests of internal/probe, apitest/spy_test.go and
// internal/api/policy_test.go; no other test may call this.
func (f *Fake) PermitProbeRequests() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.permitProbe = true
}

// AcceptIDToken makes the token-exchange route accept tok for FedClientID.
func (f *Fake) AcceptIDToken(tok string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.idToken = tok
}

// FailExchanges makes the next exchanges return these statuses, in order.
func (f *Fake) FailExchanges(statuses ...int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures = append(f.failures, statuses...)
}

// ExchangeRequests returns how many times the token-exchange endpoint was called.
func (f *Fake) ExchangeRequests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exchanges
}

// exchange mirrors Tailscale's token exchange: a form POST of client_id and jwt.
func (f *Fake) exchange(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.exchanges++
	fail := 0
	if len(f.failures) > 0 {
		fail, f.failures = f.failures[0], f.failures[1:]
	}
	want := f.idToken
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if fail != 0 {
		w.WriteHeader(fail)
		_, _ = w.Write([]byte(`{"message":"exchange failed"}`))
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("client_id") != FedClientID || want == "" || r.PostForm.Get("jwt") != want {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"identity token refused"}`))
		return
	}
	f.mu.Lock()
	f.tokenScopes[AccessToken] = "" // a federated token is unscoped: no scope field is returned
	f.mu.Unlock()
	_, _ = w.Write([]byte(`{"access_token":"` + AccessToken + `","token_type":"Bearer","expires_in":3600}`))
}

// New starts a fake API and stops it when the test ends.
func New(t testing.TB) *Fake {
	f := &Fake{t: t, routes: map[string]http.HandlerFunc{}, Scope: "devices:core:read dns:read",
		tokenScopes: map[string]string{}, deviceTags: map[string][]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Server.Close)
	return f
}

// URL is the base URL to pass as api.Options.BaseURL.
func (f *Fake) URL() string { return f.Server.URL }

// Handle registers a handler for method and escaped path.
func (f *Fake) Handle(method, path string, h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[method+" "+path] = h
}

// Fallback registers a handler for every path that has no route of its own. The
// request is recorded and its bearer token checked first, as for any other.
func (f *Fake) Fallback(h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fallback = h
}

// Raw registers a fixed response with any body (also empty) and extra headers,
// such as an ETag or a content type other than JSON.
func (f *Fake) Raw(method, path string, status int, body string, headers map[string]string) {
	f.Handle(method, path, func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// JSON registers a fixed JSON response.
func (f *Fake) JSON(method, path string, status int, body string) {
	f.Handle(method, path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// Requests returns the API requests recorded so far (token requests excluded).
func (f *Fake) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.requests...)
}

// SetDevice gives the fake a device with these tags, and registers the GET that
// reads them. A tag write updates them, so a test can read back what landed.
func (f *Fake) SetDevice(deviceID string, tags []string) {
	f.mu.Lock()
	f.deviceTags[deviceID] = append([]string(nil), tags...)
	f.mu.Unlock()
	f.Handle(http.MethodGet, "/api/v2/device/"+url.PathEscape(deviceID), func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		tags := append([]string(nil), f.deviceTags[deviceID]...)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": deviceID, "tags": tags})
	})
}

// Writes returns the tag writes the fake saw, in order.
func (f *Fake) Writes() []WriteCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]WriteCall(nil), f.writes...)
}

// TokenForm returns the form of the last token request, or an empty set when
// none was sent. A test asserts the scope and tags a plan's token asked for.
func (f *Fake) TokenForm() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tokenForm == nil {
		return url.Values{}
	}
	return f.tokenForm.Clone()
}

// TokenRequests returns how many times the token endpoint was called.
func (f *Fake) TokenRequests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == "/api/v2/oauth/token" {
		f.token(w, r)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v2/oauth/token-exchange" {
		f.exchange(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if len(body) > maxRequestBody {
		f.t.Errorf("a request body over %d bytes reached the fake", maxRequestBody)
		body = body[:maxRequestBody]
	}
	r.Body = io.NopCloser(bytes.NewReader(body)) // a handler that answers by the body reads the same bytes the fake recorded
	// A spy over every test that uses the fake: tailkeeper may send GET, POST to the
	// validate path, and the tag write a plan's writer was allowed. Any other
	// non-GET still fails the test.
	tagID, isTagWrite := tagDeviceID(r.URL.EscapedPath())
	if r.Method != http.MethodGet && !(r.Method == http.MethodPost && (r.URL.EscapedPath() == ValidatePath || isTagWrite)) {
		f.t.Errorf("tailkeeper sent %s %s: a test may send only GET, POST %s, and a tag write", r.Method, r.URL.EscapedPath(), ValidatePath)
	}
	f.mu.Lock()
	f.requests = append(f.requests, Request{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.Query(), Auth: r.Header.Get("Authorization"),
		Accept: r.Header.Get("Accept"), AcceptSent: len(r.Header.Values("Accept")) > 0, ContentType: r.Header.Get("Content-Type"), IfNoneMatch: r.Header.Get("If-None-Match"), Body: body})
	h := f.routes[r.Method+" "+r.URL.EscapedPath()]
	if h == nil {
		h = f.fallback
	}
	want := "Bearer " + AccessToken
	if f.NumberTokens {
		want = "Bearer " + f.latest
	}
	permit := f.permitProbe
	f.mu.Unlock()
	// A second spy on the validate POST: its content type selects the mode, and the
	// body must be what that mode takes (a JSON array of tests, or a policy object).
	// A mismatch would run in the other mode and read as a pass for text that was
	// never validated.
	if r.Method == http.MethodPost && r.URL.EscapedPath() == ValidatePath && !permit {
		if msg := validateMismatch(r.Header.Get("Content-Type"), body); msg != "" {
			f.t.Errorf("%s", msg)
		}
	}
	// A third spy on the details read: Tailscale's answer was observed with no Accept
	// header and with application/hujson only, and a live read that sent
	// application/json got an acl field that is not base64.
	if r.Method == http.MethodGet && r.URL.EscapedPath() == aclPath && r.URL.Query().Get("details") == "true" {
		// An empty Accept is a header too: Header.Get cannot tell it from none.
		if a := r.Header.Values("Accept"); len(a) > 0 && !(len(a) == 1 && a[0] == "application/hujson") {
			f.t.Errorf("tailkeeper read the policy with details=true and Accept %q: the observed answers are for no Accept and application/hujson only", a)
		}
	}
	if r.Header.Get("Authorization") != want {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
		return
	}
	f.dispatch(w, r, h, tagID, isTagWrite, body)
}

// dispatch answers a request whose bearer token was checked: its own tag write
// when no route was registered for it, a registered route, or a 404.
func (f *Fake) dispatch(w http.ResponseWriter, r *http.Request, h http.HandlerFunc, tagID string, isTagWrite bool, body []byte) {
	if isTagWrite {
		scope := f.recordTagWrite(r, body)
		if h == nil {
			f.answerTagWrite(w, tagID, body, scope)
			return
		}
	}
	if h == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"no fake route for ` + r.Method + ` ` + r.URL.EscapedPath() + `"}`))
		return
	}
	h(w, r)
}

// tagDeviceID returns the device ID of a tag write path, POST
// /api/v2/device/{id}/tags, or false for every other path.
func tagDeviceID(escapedPath string) (string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, "/api/v2/device/")
	if !ok {
		return "", false
	}
	escapedID, ok := strings.CutSuffix(rest, "/tags")
	if !ok || escapedID == "" || strings.Contains(escapedID, "/") {
		return "", false
	}
	id, err := url.PathUnescape(escapedID)
	if err != nil {
		return "", false
	}
	return id, true
}

// recordTagWrite records a tag write and returns the scope of the token that
// carried it, so that a test can assert both the body and what authorized it.
func (f *Fake) recordTagWrite(r *http.Request, body []byte) string {
	var req struct {
		Tags []string `json:"tags"`
	}
	_ = json.Unmarshal(body, &req)
	f.mu.Lock()
	defer f.mu.Unlock()
	scope := f.tokenScopes[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	f.writes = append(f.writes, WriteCall{Method: r.Method, Path: r.URL.EscapedPath(),
		Body: append([]byte(nil), body...), Scope: scope, Tags: append([]string(nil), req.Tags...)})
	return scope
}

// answerTagWrite is the fake's own tag write: it sets the tags when the token's
// scope includes devices:core, and refuses it with 403 otherwise. A registered
// route answers instead, so a test can script a failure.
func (f *Fake) answerTagWrite(w http.ResponseWriter, deviceID string, body []byte, scope string) {
	var req struct {
		Tags []string `json:"tags"`
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.Unmarshal(body, &req); err != nil || req.Tags == nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"the tags body is not {\"tags\":[...]}"}`))
		return
	}
	if !hasScope(scope, "devices:core") {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"the token does not carry devices:core"}`))
		return
	}
	f.mu.Lock()
	f.deviceTags[deviceID] = append([]string(nil), req.Tags...)
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"id": deviceID, "tags": req.Tags})
}

// hasScope reports whether scope, a space-separated list, holds want as a whole
// scope: devices:core:read is not devices:core.
func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

func (f *Fake) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.tokens++
	scope, expires, tok := f.Scope, f.ExpiresIn, AccessToken
	if f.NumberTokens {
		tok += "-" + strconv.Itoa(f.tokens)
	}
	f.mu.Unlock()
	if expires == 0 {
		expires = 3600
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" ||
		r.PostForm.Get("client_id") != ClientID || r.PostForm.Get("client_secret") != ClientSecret {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	f.mu.Lock()
	f.latest = tok
	f.tokenForm = r.PostForm.Clone()
	f.tokenScopes[tok] = scope
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"access_token":"` + tok + `","token_type":"Bearer","expires_in":` + strconv.Itoa(expires) + `,"scope":"` + scope + `"}`))
}

// Client returns an api.Client for the fake's tailnet using the fake OAuth client,
// with retries sleeping zero time.
func (f *Fake) Client(t testing.TB) *api.Client {
	t.Helper()
	c, err := api.New(context.Background(), Tailnet,
		creds.Read{Kind: creds.KindOAuth, ClientID: ClientID, ClientSecret: creds.NewSecret(ClientSecret), Provider: "env"},
		api.Options{BaseURL: f.URL(), Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	return c
}
