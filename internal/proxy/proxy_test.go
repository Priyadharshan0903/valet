package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const (
	devToken  = "dev-TESTONLY-0000000000000000000000"
	githubKey = "ghp_TESTONLY000000000000000000000000000"
	openKey   = "open-TESTONLY+/key="
)

// fixture is a Handler in front of a fake GitHub on TLS.
type fixture struct {
	t       *testing.T
	h       *Handler
	secrets *vault.Secrets
	store   vault.SecretStore
	logs    *bytes.Buffer
	calls   int // requests that reached the fake GitHub
}

func newFixture(t *testing.T, upstream http.HandlerFunc) *fixture {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: vault.NewMemStore(), logs: new(bytes.Buffer)}
	f.secrets = vault.NewSecrets(keys, f.store, time.Now)

	srv, roots := testTLSServer(t, "api.github.com", func(w http.ResponseWriter, r *http.Request) {
		f.calls++
		upstream(w, r)
	})
	log := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tr := ssrf.New(ssrf.Config{
		Log:      log,
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}},
		RootCAs:  roots,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	t.Cleanup(tr.CloseIdleConnections)
	f.h = New(auth.NewDevClient(devToken), vault.NewOpener(f.secrets), tr, log)

	f.set("GITHUB_TOKEN", githubKey, vault.Policy{
		AllowedHosts:   []string{"api.github.com"},
		AllowedRoutes:  []string{"GET /user", "POST /repos/*/issues", "DELETE /repos/*"},
		ApprovalRoutes: []string{"DELETE /repos/*"},
	})
	f.set("OPEN_KEY", openKey, vault.Policy{AllowedHosts: []string{"api.github.com"}, AllowedIn: []string{"headers", "query", "body"}})
	return f
}

type staticResolver struct {
	addrs []netip.Addr
}

func (r staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.addrs, nil
}

// testTLSServer serves h with a certificate valid for host. The returned pool
// trusts only that certificate.
func testTLSServer(t *testing.T, host string, h http.HandlerFunc) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool
}

func (f *fixture) set(name, value string, p vault.Policy) {
	f.t.Helper()
	p, err := p.Checked()
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, err := f.secrets.Set(context.Background(), name, []byte(value), &p); err != nil {
		f.t.Fatal(err)
	}
}

type call struct {
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         string            `json:"body,omitempty"`
	BodyEncoding string            `json:"body_encoding,omitempty"`
}

func (f *fixture) send(c call) *httptest.ResponseRecorder {
	f.t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v1/proxy", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+devToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

func (f *fixture) ok(c call) response {
	f.t.Helper()
	rec := f.send(c)
	var out response
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		f.t.Fatalf("status %d: %s (err %v)", rec.Code, rec.Body, err)
	}
	return out
}

func (f *fixture) refused(c call, status int, code string) {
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
	out := f.ok(call{Method: "POST", URL: "https://api.github.com/repos/app/issues?state=open", Headers: h, Body: `{"title":"Bug"}`})

	if a := got.Header.Get("Authorization"); a != "Bearer "+githubKey {
		t.Errorf("Authorization = %q", a)
	}
	if e := got.Header.Get("Accept-Encoding"); e != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity (R3)", e)
	}
	if got.Host != "api.github.com" || got.URL.RequestURI() != "/repos/app/issues?state=open" || string(gotBody) != `{"title":"Bug"}` {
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
	f.ok(call{
		Method: "POST", URL: "https://api.github.com/x?key={{secret:OPEN_KEY}}",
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
		call   call
		status int
		code   string
	}{
		{"placeholder in the body", call{Method: "POST", URL: "https://api.github.com/repos/app/issues", Body: "{{secret:GITHUB_TOKEN}}"}, 403, "placeholder_location_denied"},
		{"placeholder in the path", call{Method: "GET", URL: "https://api.github.com/{{secret:GITHUB_TOKEN}}"}, 403, "placeholder_location_denied"},
		{"placeholder in the host", call{Method: "GET", URL: "https://{{secret:GITHUB_TOKEN}}.evil.example/"}, 403, "placeholder_location_denied"},
		{"placeholder in a header name", call{Method: "GET", URL: "https://api.github.com/user", Headers: map[string]string{"{{secret:GITHUB_TOKEN}}": "1"}}, 403, "placeholder_location_denied"},
		{"wrong host", call{Method: "GET", URL: "https://evil.example/user", Headers: auth}, 403, "host_not_allowed"},
		{"wrong route", call{Method: "GET", URL: "https://api.github.com/orgs", Headers: auth}, 403, "route_not_allowed"},
		{"approval route", call{Method: "DELETE", URL: "https://api.github.com/repos/app", Headers: auth}, 403, "approval_required"},
		{"unknown secret", call{Method: "GET", URL: "https://api.github.com/user", Headers: bearer("NOPE")}, 403, "secret_not_permitted"},
		{"no placeholder", call{Method: "GET", URL: "https://api.github.com/user"}, 400, "no_placeholder"},
		{"plain http", call{Method: "GET", URL: "http://api.github.com/user", Headers: auth}, 403, "destination_not_allowed"},
		{"other port", call{Method: "GET", URL: "https://api.github.com:8443/user", Headers: auth}, 403, "destination_not_allowed"},
		{"IP address", call{Method: "GET", URL: "https://127.0.0.1/user", Headers: auth}, 403, "destination_not_allowed"},
		{"user info", call{Method: "GET", URL: "https://a:b@api.github.com/user", Headers: auth}, 400, "invalid_request"},
		{"relative URL", call{Method: "GET", URL: "/user", Headers: auth}, 400, "invalid_request"},
		{"opaque URL", call{Method: "GET", URL: "https:api.github.com/user", Headers: auth}, 400, "invalid_request"},
		{"unknown method", call{Method: "CONNECT", URL: "https://api.github.com/user", Headers: auth}, 400, "invalid_request"},
		{"lower case method", call{Method: "get", URL: "https://api.github.com/user", Headers: auth}, 400, "invalid_request"},
		{"host header", call{Method: "GET", URL: "https://api.github.com/user", Headers: with("Host", "evil.example")}, 403, "header_not_allowed"},
		{"line break in a header", call{Method: "GET", URL: "https://api.github.com/user", Headers: with("X-A", "1\r\nHost: evil.example")}, 400, "invalid_request"},
		{"space in a header name", call{Method: "GET", URL: "https://api.github.com/user", Headers: with("Host ", "evil.example")}, 400, "invalid_request"},
		{"repeated header", call{Method: "GET", URL: "https://api.github.com/user", Headers: with("authorization", "x")}, 400, "invalid_request"},
		{"bad base64", call{Method: "POST", URL: "https://api.github.com/repos/app/issues", Headers: auth, Body: "%", BodyEncoding: "base64"}, 400, "invalid_request"},
		{"unknown encoding", call{Method: "POST", URL: "https://api.github.com/repos/app/issues", Headers: auth, BodyEncoding: "gzip"}, 400, "invalid_request"},
		{"body too large", call{Method: "POST", URL: "https://api.github.com/repos/app/issues", Headers: auth, Body: strings.Repeat("a", MaxRequestBody+1)}, 413, "request_too_large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { f.refused(tt.call, tt.status, tt.code) })
	}
	if f.calls != 0 {
		t.Fatalf("%d refused requests reached the destination", f.calls)
	}
}

func TestIdentityComesFirst(t *testing.T) {
	f := newFixture(t, hello)
	for _, header := range []string{"", "Bearer wrong"} {
		r := httptest.NewRequest("POST", "/v1/proxy", strings.NewReader("not even JSON"))
		r.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: status %d, want 401", header, rec.Code)
		}
	}
	// A2: a client ID in the body is not a field at all.
	r := httptest.NewRequest("POST", "/v1/proxy", strings.NewReader(`{"method":"GET","url":"https://api.github.com/user","client_id":"admin"}`))
	r.Header.Set("Authorization", "Bearer "+devToken)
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
		w.Header().Set("Location", "https://api.github.com/next?token="+key)
		_, _ = io.WriteString(w, "plain "+key+" base64 "+base64.StdEncoding.EncodeToString([]byte("user:"+key)))
	})
	// OPEN_KEY looks like no known key format, so only the value itself can find it.
	for name, key := range map[string]string{"GITHUB_TOKEN": githubKey, "OPEN_KEY": openKey} {
		out := f.ok(call{Method: "GET", URL: "https://api.github.com/user", Headers: bearer(name)})
		all := out.Body + strings.Join(out.Headers["X-Echo"], "") + strings.Join(out.Headers["Location"], "")
		if strings.Contains(all, "TESTONLY") || strings.Contains(all, base64.StdEncoding.EncodeToString([]byte("user:" + key))[8:20]) {
			t.Errorf("%s came back: %+v", name, out)
		}
		if !strings.Contains(out.Body, "plain "+Redacted) {
			t.Errorf("%s: body = %q", name, out.Body)
		}
	}
}

// R3: a compressed answer would hide the key from the scan.
func TestCompressedResponseIsRefused(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, r.Header.Get("Authorization"))
		_ = zw.Close()
	})
	f.refused(call{Method: "GET", URL: "https://api.github.com/user", Headers: bearer("GITHUB_TOKEN")}, 502, "response_encoded")
}

func TestRedirectIsReturnedNotFollowed(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://api.github.com/user", http.StatusFound)
	})
	out := f.ok(call{Method: "GET", URL: "https://api.github.com/user", Headers: bearer("GITHUB_TOKEN")})
	if out.Status != http.StatusFound || f.calls != 1 {
		t.Fatalf("status %d after %d calls, want one 302", out.Status, f.calls)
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
			c := call{Method: "GET", URL: "https://api.github.com/user", Headers: bearer("GITHUB_TOKEN")}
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
	f.refused(call{Method: "GET", URL: "https://api.github.com/user", Headers: bearer("GITHUB_TOKEN")}, 504, "upstream_timeout")
}

// Go's transport errors can quote the URL, which may hold a filled-in key.
func TestTransportErrorsDoNotLeak(t *testing.T) {
	f := newFixture(t, hello)
	f.h.transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial " + r.URL.String(), Err: io.ErrUnexpectedEOF}
	})
	f.refused(call{Method: "GET", URL: "https://api.github.com/x?k={{secret:OPEN_KEY}}"}, 502, "upstream_failed")
	if logs := f.logs.String(); !strings.Contains(logs, "upstream call failed") || strings.Contains(logs, "TESTONLY") {
		t.Fatalf("logs = %s", logs)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failingTouch is a store whose last_used_at write fails.
type failingTouch struct{ vault.SecretStore }

func (failingTouch) Touch(context.Context, string, time.Time) error { return io.ErrUnexpectedEOF }

func TestFailedLastUsedUpdateDoesNotFailTheRequest(t *testing.T) {
	f := newFixture(t, hello)
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	f.secrets = vault.NewSecrets(keys, failingTouch{vault.NewMemStore()}, time.Now)
	f.h.secrets = vault.NewOpener(f.secrets)
	f.set("GITHUB_TOKEN", githubKey, vault.Policy{AllowedHosts: []string{"api.github.com"}})
	f.ok(call{Method: "GET", URL: "https://api.github.com/user", Headers: bearer("GITHUB_TOKEN")})
	if !strings.Contains(f.logs.String(), "could not update last_used_at") {
		t.Fatal("the failure was not logged")
	}
}
