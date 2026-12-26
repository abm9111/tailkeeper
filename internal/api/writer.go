package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	tailscale "tailscale.com/client/tailscale/v2"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/abm9111/tailkeeper/internal/creds"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// WriteCred is the write credential a Writer authenticates with.
type WriteCred = creds.Write

// Writer performs the API calls of one plan's steps, and nothing else. Its guard
// allows GET and exactly the operations the plan lists, so a bug elsewhere cannot
// widen what the child sends (spec §4, §9.2). It is separate from Client, whose
// guard allows only reads and the validate POST.
type Writer struct {
	base    *url.URL
	tailnet string
	http    *http.Client
	retries int
	maxBody int64
	timeout time.Duration
	sleep   func(context.Context, time.Duration) error
}

// NewWriter builds a Writer for tailnet using cred, whose token request carries
// scopes and optional tags (§7.4). allowed holds the operations the plan's steps need, each
// "METHOD escapedPath", such as "POST /api/v2/device/nAAAA11CNTRL/tags"; GET is
// always allowed. It makes no network call. ctx must outlive the Writer: token
// requests made on its behalf stop when ctx ends.
//
// For an OAuth client the token request carries scopes and optional tags; when
// tags is empty the token inherits the client's own tags (needed for device tag
// writes, where the client's owner tag must remain on the token for tagOwners).
// For a federated identity the token is unscoped: whether the exchange endpoint
// accepts narrower scopes is unverified, so the identity must be one per class
// until it is.
func NewWriter(ctx context.Context, tailnet string, cred creds.Write, scopes, tags, allowed []string, opt Options) (*Writer, error) {
	if opt.BaseURL == "" {
		opt.BaseURL = DefaultBaseURL
	}
	base, err := url.Parse(strings.TrimRight(opt.BaseURL, "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, tkerr.New(tkerr.ConfigInvalid, "invalid API base URL", "")
	}
	if len(scopes) == 0 {
		return nil, tkerr.New(tkerr.Internal, "the plan lists no scopes, so its token cannot be narrowed to it",
			"this is a tailkeeper bug; report it")
	}
	opt = writerDefaults(opt)
	allowedOps, err := writerOperations(allowed)
	if err != nil {
		return nil, err
	}
	hc, err := writerHTTP(ctx, base, cred, scopes, tags, opt)
	if err != nil {
		return nil, err
	}
	next := hc.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	hc.Transport = &writeGuard{next: next, allowed: allowedOps}
	return &Writer{base: base, tailnet: tailnet, http: hc, retries: opt.Retries, maxBody: opt.MaxBody, timeout: opt.Timeout, sleep: opt.Sleep}, nil
}

// writerDefaults fills the unset options with the writer's defaults.
func writerDefaults(opt Options) Options {
	if opt.Transport == nil {
		opt.Transport = http.DefaultTransport
	}
	if opt.Timeout == 0 {
		opt.Timeout = 60 * time.Second
	}
	if opt.Retries == 0 {
		opt.Retries = 3
	}
	if opt.Retries < 0 {
		opt.Retries = 0
	}
	if opt.MaxBody == 0 {
		opt.MaxBody = 64 << 20
	}
	if opt.Sleep == nil {
		opt.Sleep = sleepCtx
	}
	return opt
}

// writerOperations turns the plan's "METHOD /path" operations into the set the
// guard allows. A malformed entry is a tailkeeper bug, never a caller's mistake.
func writerOperations(allowed []string) (map[string]bool, error) {
	allowedOps := make(map[string]bool, len(allowed))
	for _, op := range allowed {
		method, path, ok := strings.Cut(op, " ")
		if !ok || method == "" || path == "" || !strings.HasPrefix(path, "/") {
			return nil, tkerr.New(tkerr.Internal, "a writer operation is not \"METHOD /path\"", "this is a tailkeeper bug; report it")
		}
		allowedOps[method+" "+path] = true
	}
	return allowedOps, nil
}

// tokenRedirectError is a token request's redirect, refused. The client secret
// travels in the request body, so following the answer would resend it to whatever
// host that answer names.
type tokenRedirectError struct{ host string }

// Error names the refusal, never the secret: only the redirect target's host is in
// it, and that text is server input, so a surface sanitizes it like any other.
func (e *tokenRedirectError) Error() string {
	return "the token endpoint redirected to " + e.host + ", and tailkeeper does not follow a redirect there"
}

// tokenRedirect is the CheckRedirect of the client while it asks for a token: a
// redirect is an error, not a response, so no second request is made and the
// failure carries the reason instead of looking like a rejected client.
func tokenRedirect(req *http.Request, _ []*http.Request) error {
	return &tokenRedirectError{host: req.URL.Hostname()}
}

// writerHTTP builds the client a Writer's credential authenticates with. A
// federated identity's token is unscoped (see NewWriter).
func writerHTTP(ctx context.Context, base *url.URL, cred creds.Write, scopes, tags []string, opt Options) (*http.Client, error) {
	plain := &http.Client{Transport: &uaTransport{next: opt.Transport}, Timeout: opt.Timeout, CheckRedirect: tokenRedirect}
	switch cred.Kind {
	case creds.KindOAuth:
		cc := clientcredentials.Config{
			ClientID:     cred.ClientID,
			ClientSecret: cred.ClientSecret.Reveal(),
			TokenURL:     base.String() + "/api/v2/oauth/token",
			AuthStyle:    oauth2.AuthStyleInParams,
			Scopes:       scopes,
		}
		if len(tags) > 0 {
			cc.EndpointParams = url.Values{"tags": {strings.Join(tags, " ")}}
		}
		tokCtx := context.WithValue(ctx, oauth2.HTTPClient, plain)
		return &http.Client{
			Transport:     &oauth2.Transport{Source: cc.TokenSource(tokCtx), Base: plain.Transport},
			CheckRedirect: noRedirect,
		}, nil
	case creds.KindFederated:
		idTok := cred.IDToken
		fed := &tailscale.IdentityFederation{
			ClientID:    cred.ClientID,
			IDTokenFunc: func() (string, error) { return idTok(ctx) },
		}
		h := fed.HTTPClient(plain, base.String())
		// The exchange endpoint refuses a redirect; a 3xx on an API call is still
		// reported as a response, as it is for the OAuth client.
		h.CheckRedirect = noRedirect
		h.Timeout = 0
		return h, nil
	}
	return nil, tkerr.New(tkerr.CredentialUnavailable, "no write credential configured", "")
}

// Tailnet returns the tailnet ID this writer is bound to.
func (w *Writer) Tailnet() string { return w.tailnet }

// writeGuard is the write client's outermost transport. It sends GET, and the
// operations the plan listed, and refuses anything else before it leaves the
// process.
type writeGuard struct {
	next    http.RoundTripper
	allowed map[string]bool // "METHOD escapedPath" of the plan's writes
}

func (g *writeGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet || g.allowed[req.Method+" "+req.URL.EscapedPath()] {
		return g.next.RoundTrip(req)
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return nil, &writeRefusal{method: req.Method, path: req.URL.EscapedPath()}
}

// writeRefusal is the write guard's error; do reports it as a tailkeeper bug and
// never retries it.
type writeRefusal struct{ method, path string }

func (r *writeRefusal) Error() string {
	return fmt.Sprintf("tailkeeper's write client refuses %s %s: it sends only GET and the operations the plan lists", r.method, r.path)
}

// DeviceTags reads the device's tags with fields=default, so that only tags and
// the fields beside them are asked for. A read is retried like any other.
func (w *Writer) DeviceTags(ctx context.Context, deviceID string) ([]string, error) {
	path := Path("device/%s", deviceID)
	if err := checkPath(path); err != nil {
		return nil, err
	}
	q := url.Values{"fields": {"default"}}.Encode()
	var out struct {
		Tags []string `json:"tags"`
	}
	err := w.retry(ctx, func() error {
		_, err := w.do(ctx, http.MethodGet, w.base.String()+path+"?"+q, nil, "", "application/json", func(body io.Reader, _ *http.Response) error {
			return decodeOne(body, &out)
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out.Tags, nil
}

// SetDeviceTags replaces the device's tags: POST /api/v2/device/{id}/tags. It
// returns the HTTP status and is never retried, whatever the answer: a write
// whose answer was lost may have landed, and the plan reports outcome_unknown
// (§9.5).
func (w *Writer) SetDeviceTags(ctx context.Context, deviceID string, tags []string) (int, error) {
	path := Path("device/%s/tags", deviceID)
	if err := checkPath(path); err != nil {
		return 0, err
	}
	body, err := json.Marshal(struct {
		Tags []string `json:"tags"`
	}{Tags: tags})
	if err != nil {
		return 0, tkerr.Wrap(tkerr.Internal, err, "cannot encode the tag list", "")
	}
	return w.do(ctx, http.MethodPost, w.base.String()+path, body, "application/json", "application/json", func(r io.Reader, _ *http.Response) error {
		_, _ = io.Copy(io.Discard, r)
		return nil
	})
}

// do sends one request and hands a 2xx body, bounded by maxBody, to read. It
// returns the HTTP status, which a write reports even when it failed.
func (w *Writer) do(ctx context.Context, method, rawURL string, body []byte, contentType, accept string, read func(io.Reader, *http.Response) error) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	var rb io.Reader
	if body != nil {
		rb = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rb)
	if err != nil {
		return 0, tkerr.Wrap(tkerr.Internal, err, "cannot build request", "")
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := w.http.Do(req)
	if r := (*writeRefusal)(nil); errors.As(err, &r) {
		return 0, tkerr.New(tkerr.Internal, r.Error(), "this is a tailkeeper bug; report it")
	}
	if err != nil {
		return 0, transportError(err)
	}
	defer func() { _ = resp.Body.Close() }() // read only
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, statusError(resp)
	}
	lr := &io.LimitedReader{R: resp.Body, N: w.maxBody + 1}
	if err := read(lr, resp); err != nil {
		if lr.N <= 0 {
			return resp.StatusCode, w.bodyTooLarge()
		}
		if _, ok := tkerr.As(err); ok {
			return resp.StatusCode, err
		}
		return resp.StatusCode, tkerr.Wrap(tkerr.APIError, err, "the API returned a body tailkeeper could not decode", "the API may have changed; run `tailkeeper doctor --probe`")
	}
	if lr.N > 0 {
		_, _ = io.Copy(io.Discard, lr)
	}
	if lr.N <= 0 {
		return resp.StatusCode, w.bodyTooLarge()
	}
	return resp.StatusCode, nil
}

// bodyTooLarge is the error for a response body over the writer's limit.
func (w *Writer) bodyTooLarge() error {
	return tkerr.Wrap(tkerr.APIError, ErrBodyTooLarge, fmt.Sprintf("response exceeded %d bytes", w.maxBody), "narrow the request if it has filters or a time window")
}

// retry runs a read until it succeeds, fails for good, or runs out of retries.
// Only reads use it: a write is sent once.
func (w *Writer) retry(ctx context.Context, attempt func() error) error {
	var lastErr error
	for n := 0; ; n++ {
		if n > 0 {
			if err := w.sleep(ctx, backoff(n, lastErr)); err != nil {
				return tkerr.Wrap(tkerr.APIError, err, "request cancelled", "")
			}
		}
		err := attempt()
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return tkerr.Wrap(tkerr.APIError, ctx.Err(), "request cancelled", "")
		}
		if !retryable(err) || n >= w.retries {
			return err
		}
	}
}
