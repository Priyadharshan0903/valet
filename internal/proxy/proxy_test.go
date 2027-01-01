package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/ratelimit"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/ssrf/ssrftest"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const (
	testToken = "TESTONLY-access-token"
	rateLimit = 100
	githubKey = "ghp_TESTONLY000000000000000000000000000"
	openKey   = "open-TESTONLY+/key="
)

// fixture is a Handler in front of a fake GitHub on TLS. It is called
// example.com, because that is the name in httptest's certificate.
type fixture struct {
	t       *testing.T
	h       *Handler
	secrets *vault.Secrets
	store   vault.SecretStore
	audit   *audit.Log
	logs    *bytes.Buffer
	calls   atomic.Int32 // requests that reached the fake GitHub
}

func newFixture(t *testing.T, upstream http.HandlerFunc) *fixture {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: vault.NewMemStore(), logs: new(bytes.Buffer)}
	f.secrets = vault.NewSecrets(keys, f.store, time.Now)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		upstream(w, r)
	}))
	t.Cleanup(srv.Close)
	log := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.audit = audit.New(nil, audit.Table, time.Now)
	now := time.Now() // stands still, so that no new minute begins during a test
	f.h = New(Config{
		Auth: login{}, Secrets: vault.NewOpener(f.secrets), Audit: f.audit, Log: log, Transport: ssrftest.Transport(srv, log),
		Limits: ratelimit.New(table.New[ratelimit.Window](nil, ratelimit.Table), func() time.Time { return now }),
	})

	f.set("GITHUB_TOKEN", githubKey, vault.Policy{
		AllowedHosts:   []string{"example.com"},
		AllowedRoutes:  []string{"GET /user", "POST /repos/*/issues", "DELETE /repos/*"},
		ApprovalRoutes: []string{"DELETE /repos/*"},
	})
	f.set("OPEN_KEY", openKey, vault.Policy{AllowedHosts: []string{"example.com"}, AllowedIn: []string{"headers", "query", "body"}})
	return f
}

// login knows one client. Real tokens and proofs are tested in internal/auth.
type login struct{}

func (login) Authenticate(r *http.Request) (auth.Client, error) {
	if r.Header.Get("Authorization") != "DPoP "+testToken {
		return auth.Client{}, problem.New(http.StatusUnauthorized, "invalid_token", "A valid access token is required.")
	}
	return auth.Client{ID: "cli_test", Name: "laptop", RateLimit: rateLimit, Scope: policy.Scope{Secrets: []string{"GITHUB_TOKEN", "OPEN_KEY", "BIG"}}}, nil
}

func (f *fixture) set(name, value string, p vault.Policy) {
	f.t.Helper()
	p, err := p.Checked()
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, err := f.secrets.Set(context.Background(), name, []byte(value), &p, vault.AnyRevision); err != nil {
		f.t.Fatal(err)
	}
}

type request = api.ProxyRequest

func (f *fixture) send(c request) *httptest.ResponseRecorder {
	f.t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v1/proxy", bytes.NewReader(body))
	r.Header.Set("Authorization", "DPoP "+testToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

func (f *fixture) ok(c request) api.ProxyResponse {
	f.t.Helper()
	rec := f.send(c)
	var out api.ProxyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		f.t.Fatalf("status %d: %s (err %v)", rec.Code, rec.Body, err)
	}
	return out
}

func (f *fixture) refused(c request, status int, code string) {
	f.t.Helper()
	rec := f.send(c)
	if rec.Code != status || !strings.Contains(rec.Body.String(), `"code":"`+code+`"`) {
		f.t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, status, code)
	}
	if strings.Contains(rec.Body.String(), "TESTONLY") {
		f.t.Fatalf("the error holds a secret: %s", rec.Body)
	}
}

func bearer(name string) map[string]string {
	return map[string]string{"Authorization": "Bearer {{secret:" + name + "}}"}
}

func hello(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }

func TestHeaderPlaceholderReachesTheDestination(t *testing.T) {
	var got *http.Request
	var gotBody []byte
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Add("X-Many", "1")
		w.Header().Add("X-Many", "2")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":1}`)
	})
	h := bearer("GITHUB_TOKEN")
	h["Accept"] = "application/vnd.github+json"
	h["Accept-Encoding"] = "gzip"
	h["Content-Length"] = "999"
	out := f.ok(request{Method: "POST", URL: "https://example.com/repos/app/issues?state=open", Headers: h, Body: `{"title":"Bug"}`})

	if a := got.Header.Get("Authorization"); a != "Bearer "+githubKey {
		t.Errorf("Authorization = %q", a)
	}
	if e := got.Header.Get("Accept-Encoding"); e != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity (R3)", e)
	}
	if got.Host != "example.com" || got.URL.RequestURI() != "/repos/app/issues?state=open" || string(gotBody) != `{"title":"Bug"}` {
		t.Errorf("upstream saw %s %s with body %q", got.Host, got.URL.RequestURI(), gotBody)
	}
	if out.Status != 201 || out.Body != `{"id":1}` || out.BodyEncoding != "utf8" || out.RequestID == "" {
		t.Errorf("answer = %+v", out)
	}
	if len(out.Headers["X-Many"]) != 2 {
		t.Errorf("X-Many = %v, want both values", out.Headers["X-Many"])
	}
	for _, name := range []string{"Keep-Alive", "Connection", "Content-Length", "Transfer-Encoding"} {
		if _, there := out.Headers[name]; there {
			t.Errorf("the answer still has %s", name)
		}
	}

	rec, err := f.store.Get(context.Background(), "GITHUB_TOKEN")
	if err != nil || rec.LastUsedAt.IsZero() {
		t.Errorf("last_used_at was not updated (err %v)", err)
	}
}

func TestQueryAndBodyPlaceholders(t *testing.T) {
	var query, body string
	f := newFixture(t, func(_ http.ResponseWriter, r *http.Request) {
		query = r.URL.Query().Get("key")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	})
	f.ok(request{
		Method: "POST", URL: "https://example.com/x?key={{secret:OPEN_KEY}}",
		Body: base64.StdEncoding.EncodeToString([]byte("k={{secret:OPEN_KEY}}")), BodyEncoding: "base64",
	})
	if query != openKey || body != "k="+openKey {
		t.Fatalf("query = %q, body = %q", query, body)
	}
}

func TestRefusedRequestsNeverReachTheDestination(t *testing.T) {
	f := newFixture(t, hello)
	auth := bearer("GITHUB_TOKEN")
	with := func(k, v string) map[string]string {
		h := bearer("GITHUB_TOKEN")
		h[k] = v
		return h
	}
	tests := []struct {
		name   string
		call   request
		status int
		code   string
	}{
		{"placeholder in the body", request{Method: "POST", URL: "https://example.com/repos/app/issues", Body: "{{secret:GITHUB_TOKEN}}"}, 403, "placeholder_location_denied"},
		{"placeholder in the path", request{Method: "GET", URL: "https://example.com/{{secret:GITHUB_TOKEN}}"}, 403, "placeholder_location_denied"},
		{"placeholder in the host", request{Method: "GET", URL: "https://{{secret:GITHUB_TOKEN}}.evil.example/"}, 403, "placeholder_location_denied"},
		{"placeholder in a header name", request{Method: "GET", URL: "https://example.com/user", Headers: map[string]string{"{{secret:GITHUB_TOKEN}}": "1"}}, 403, "placeholder_location_denied"},
		{"wrong host", request{Method: "GET", URL: "https://evil.example/user", Headers: auth}, 403, "host_not_allowed"},
		{"wrong route", request{Method: "GET", URL: "https://example.com/orgs", Headers: auth}, 403, "route_not_allowed"},
		{"approval route", request{Method: "DELETE", URL: "https://example.com/repos/app", Headers: auth}, 403, "approval_required"},
		{"unknown secret", request{Method: "GET", URL: "https://example.com/user", Headers: bearer("NOPE")}, 403, "secret_not_permitted"},
		{"no placeholder", request{Method: "GET", URL: "https://example.com/user"}, 400, "no_placeholder"},
		{"plain http", request{Method: "GET", URL: "http://example.com/user", Headers: auth}, 403, "destination_not_allowed"},
		{"other port", request{Method: "GET", URL: "https://example.com:8443/user", Headers: auth}, 403, "destination_not_allowed"},
		{"IP address", request{Method: "GET", URL: "https://127.0.0.1/user", Headers: auth}, 403, "destination_not_allowed"},
		{"user info", request{Method: "GET", URL: "https://a:b@example.com/user", Headers: auth}, 400, "invalid_request"},
		{"relative URL", request{Method: "GET", URL: "/user", Headers: auth}, 400, "invalid_request"},
		{"opaque URL", request{Method: "GET", URL: "https:example.com/user", Headers: auth}, 400, "invalid_request"},
		{"unknown method", request{Method: "CONNECT", URL: "https://example.com/user", Headers: auth}, 400, "invalid_request"},
		{"lower case method", request{Method: "get", URL: "https://example.com/user", Headers: auth}, 400, "invalid_request"},
		{"host header", request{Method: "GET", URL: "https://example.com/user", Headers: with("Host", "evil.example")}, 403, "header_not_allowed"},
		{"line break in a header", request{Method: "GET", URL: "https://example.com/user", Headers: with("X-A", "1\r\nHost: evil.example")}, 400, "invalid_request"},
		{"space in a header name", request{Method: "GET", URL: "https://example.com/user", Headers: with("Host ", "evil.example")}, 400, "invalid_request"},
		{"repeated header", request{Method: "GET", URL: "https://example.com/user", Headers: with("authorization", "x")}, 400, "invalid_request"},
		{"bad base64", request{Method: "POST", URL: "https://example.com/repos/app/issues", Headers: auth, Body: "%", BodyEncoding: "base64"}, 400, "invalid_request"},
		{"unknown encoding", request{Method: "POST", URL: "https://example.com/repos/app/issues", Headers: auth, BodyEncoding: "gzip"}, 400, "invalid_request"},
		{"body too large", request{Method: "POST", URL: "https://example.com/repos/app/issues", Headers: auth, Body: strings.Repeat("a", MaxRequestBody+1)}, 413, "request_too_large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { f.refused(tt.call, tt.status, tt.code) })
	}
	if f.calls.Load() != 0 {
		t.Fatalf("%d refused requests reached the destination", f.calls.Load())
	}
}

func TestIdentityComesFirst(t *testing.T) {
	f := newFixture(t, hello)
	for _, header := range []string{"", "DPoP wrong"} {
		r := httptest.NewRequest("POST", "/v1/proxy", strings.NewReader("not even JSON"))
		r.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: status %d, want 401", header, rec.Code)
		}
	}
	// A2: a client ID in the body is not a field at all.
	r := httptest.NewRequest("POST", "/v1/proxy", strings.NewReader(`{"method":"GET","url":"https://example.com/user","client_id":"admin"}`))
	r.Header.Set("Authorization", "DPoP "+testToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("client_id in the body: status %d, want 400", rec.Code)
	}
}

// An upstream that echoes the key back, in any form, must not leak it.
func TestEchoedKeysAreRedacted(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("X-Echo", key)
		w.Header().Set("Location", "https://example.com/next?token="+key)
		_, _ = io.WriteString(w, "plain "+key+" base64 "+base64.StdEncoding.EncodeToString([]byte("user:"+key)))
	})
	// OPEN_KEY looks like no known key format, so only the value itself can find it.
	for name, key := range map[string]string{"GITHUB_TOKEN": githubKey, "OPEN_KEY": openKey} {
		out := f.ok(request{Method: "GET", URL: "https://example.com/user", Headers: bearer(name)})
		all := out.Body + strings.Join(out.Headers["X-Echo"], "") + strings.Join(out.Headers["Location"], "")
		if strings.Contains(all, "TESTONLY") || strings.Contains(all, base64.StdEncoding.EncodeToString([]byte("user:" + key))[8:20]) {
			t.Errorf("%s came back: %+v", name, out)
		}
		if !strings.Contains(out.Body, "plain "+Redacted) {
			t.Errorf("%s: body = %q", name, out.Body)
		}
	}
}

// A destination controls the names of its headers too, and old ones send Latin-1.
func TestOddResponseHeaders(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["X-"+hex.EncodeToString([]byte(openKey))] = []string{"1"}
		w.Header().Set("X-City", "caf\xe9")
	})
	out := f.ok(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("OPEN_KEY")})
	for name := range out.Headers {
		if strings.Contains(strings.ToLower(name), hex.EncodeToString([]byte("TESTONLY"))) {
			t.Errorf("the key came back in the name %s", name)
		}
	}
	if got := out.Headers["X-City"]; len(got) != 1 || got[0] != "caf\uFFFD" {
		t.Errorf("X-City = %q", got)
	}
}

// Replacing the bytes that JSON cannot carry must not complete a key.
func TestRepairedHeaderHasNoKey(t *testing.T) {
	const key = "TESTONLY-value-\uFFFD-tail"
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Echo", "TESTONLY-value-\xe9-tail") })
	f.set("OPEN_KEY", key, vault.Policy{AllowedHosts: []string{"example.com"}, AllowedIn: []string{"body"}})
	out := f.ok(request{Method: "POST", URL: "https://example.com/x", Body: "{{secret:OPEN_KEY}}"})
	if got := out.Headers["X-Echo"]; len(got) != 1 || got[0] != Redacted {
		t.Errorf("X-Echo = %q", got)
	}
}

func TestManyPlaceholdersAreRefused(t *testing.T) {
	f := newFixture(t, hello)
	f.set("BIG", strings.Repeat("a", vault.MaxValueSize), vault.Policy{AllowedHosts: []string{"example.com"}, AllowedIn: []string{"body"}})
	f.refused(request{Method: "POST", URL: "https://example.com/x", Body: strings.Repeat("{{secret:BIG}}", 1000)}, 413, "request_too_large")
}

// R3: a compressed answer would hide the key from the scan.
func TestCompressedResponseIsRefused(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, r.Header.Get("Authorization"))
		_ = zw.Close()
	})
	f.refused(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")}, 502, "response_encoded")
}

func TestRedirectIsReturnedNotFollowed(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/user", http.StatusFound)
	})
	out := f.ok(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")})
	if out.Status != http.StatusFound || f.calls.Load() != 1 {
		t.Fatalf("status %d after %d calls, want one 302", out.Status, f.calls.Load())
	}
}

func TestResponseSizesAndEncodings(t *testing.T) {
	tests := []struct {
		name, body   string
		wantEncoding string // "" means refused
	}{
		{"text", "hello", "utf8"},
		{"binary", "\xff\x00\x01", "base64"},
		{"1 MB of text", strings.Repeat("a", 1<<20), "utf8"},
		{"over 1 MB of text", strings.Repeat("a", 1<<20+1), "base64"},
		{"4 MB", strings.Repeat("a", MaxResponseBody), "base64"},
		{"over 4 MB", strings.Repeat("a", MaxResponseBody+1), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tt.body) })
			c := request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")}
			if tt.wantEncoding == "" {
				f.refused(c, 502, "response_too_large")
				return
			}
			out := f.ok(c)
			got := []byte(out.Body)
			if out.BodyEncoding == "base64" {
				got, _ = base64.StdEncoding.DecodeString(out.Body)
			}
			if out.BodyEncoding != tt.wantEncoding || string(got) != tt.body {
				t.Fatalf("encoding %s with %d bytes, want %s with %d", out.BodyEncoding, len(got), tt.wantEncoding, len(tt.body))
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	f := newFixture(t, func(_ http.ResponseWriter, r *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	f.h.timeout = 50 * time.Millisecond
	f.refused(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")}, 504, "upstream_timeout")
}

// Go's transport errors can quote the URL, which may hold a filled-in key.
func TestTransportErrorsDoNotLeak(t *testing.T) {
	f := newFixture(t, hello)
	f.h.transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial " + r.URL.String(), Err: io.ErrUnexpectedEOF}
	})
	f.refused(request{Method: "GET", URL: "https://example.com/x?k={{secret:OPEN_KEY}}"}, 502, "upstream_failed")
	if logs := f.logs.String(); !strings.Contains(logs, "upstream call failed") || strings.Contains(logs, "TESTONLY") {
		t.Fatalf("logs = %s", logs)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failingTouch is a store whose last_used_at write fails.
type failingTouch struct{ vault.SecretStore }

func (failingTouch) Touch(context.Context, string, time.Time) error { return io.ErrUnexpectedEOF }

// The guard's own error reaches the caller, without the address behind it.
func TestInternalDestinationIsRefused(t *testing.T) {
	f := newFixture(t, hello)
	f.h.transport = ssrf.New(ssrf.Config{
		Log:      slog.New(slog.DiscardHandler),
		Resolver: ssrftest.Resolver("169.254.169.254"),
	})
	rec := f.send(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "destination_not_allowed") || strings.Contains(rec.Body.String(), "169.254") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

func TestFailedLastUsedUpdateDoesNotFailTheRequest(t *testing.T) {
	f := newFixture(t, hello)
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	f.secrets = vault.NewSecrets(keys, failingTouch{vault.NewMemStore()}, time.Now)
	f.h.Secrets = vault.NewOpener(f.secrets)
	f.set("GITHUB_TOKEN", githubKey, vault.Policy{AllowedHosts: []string{"example.com"}})
	f.ok(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")})
	if !strings.Contains(f.logs.String(), "could not update last_used_at") {
		t.Fatal("the failure was not logged")
	}
}
