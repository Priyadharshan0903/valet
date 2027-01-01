package runner

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

// fakeBroker records what the helper sent to Valet.
type fakeBroker struct {
	got  []api.ProxyRequest
	resp *api.ProxyResponse
	err  error
}

func (b *fakeBroker) Catalog(context.Context) ([]api.CatalogEntry, error) {
	return entries("GITHUB_TOKEN"), nil
}

func (b *fakeBroker) Proxy(_ context.Context, r api.ProxyRequest) (*api.ProxyResponse, error) {
	b.got = append(b.got, r)
	return b.resp, b.err
}

// fixture is a running helper. "example.com" is the only catalog host. Direct
// requests and tunnels go to real, a TLS server with its own certificate.
type fixture struct {
	*helper
	broker      *fakeBroker
	client      *http.Client // trusts the run's CA and real's certificate
	real        *httptest.Server
	realCalls   []*http.Request
	realBodies  []string
	realHandler http.HandlerFunc
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{broker: &fakeBroker{resp: &api.ProxyResponse{Status: 200, Body: "from valet"}}}
	f.realHandler = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "from the real host") }
	f.real = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.realCalls, f.realBodies = append(f.realCalls, r), append(f.realBodies, string(b))
		f.realHandler(w, r)
	}))
	t.Cleanup(f.real.Close)

	ca, err := newAuthority([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if f.helper, err = startHelper(context.Background(), f.broker, ca); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	toReal := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.real.Listener.Addr().String())
	}
	roots := ca.pool()
	roots.AddCert(f.real.Certificate())
	f.dial = toReal
	f.direct = &http.Transport{DialContext: toReal, TLSClientConfig: &tls.Config{RootCAs: roots}, DisableCompression: true}

	proxyURL, err := url.Parse(f.url())
	if err != nil {
		t.Fatal(err)
	}
	f.client = &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots}, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t.Cleanup(f.client.CloseIdleConnections)
	return f
}

func (f *fixture) do(t *testing.T, method, url, body string, header ...string) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	resp, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

const placeholderHeader = "Bearer {{secret:GITHUB_TOKEN}}"

func TestPlaceholderRequestGoesToValet(t *testing.T) {
	f := newFixture(t)
	f.broker.resp = &api.ProxyResponse{
		Status: 201, Headers: map[string][]string{"X-Many": {"1", "2"}, "Valet-Error": {"faked"}},
		Body: base64.StdEncoding.EncodeToString([]byte("\xffbinary")), BodyEncoding: "base64", RequestID: "r1",
	}
	resp, body := f.do(t, "POST", "https://example.com/a%20b?q=1", `{"x":1}`,
		"Authorization", placeholderHeader, "Accept", "a", "Accept", "b", "Cookie", "c=1", "Accept-Encoding", "gzip")

	if resp.StatusCode != 201 || body != "\xffbinary" || len(resp.Header.Values("X-Many")) != 2 || resp.Header.Get("Valet-Request-Id") != "r1" {
		t.Errorf("the command got %d %q %v", resp.StatusCode, body, resp.Header)
	}
	if resp.Header.Get("Valet-Error") != "" {
		t.Error("the destination could fake a Valet-Error header")
	}
	if len(f.broker.got) != 1 || len(f.realCalls) != 0 {
		t.Fatalf("%d requests to Valet and %d direct ones, want 1 and 0", len(f.broker.got), len(f.realCalls))
	}
	got := f.broker.got[0]
	if got.Method != "POST" || got.URL != "https://example.com/a%20b?q=1" || got.Body != `{"x":1}` || got.BodyEncoding != "utf8" {
		t.Errorf("Valet got %+v", got)
	}
	if got.Headers["Authorization"] != placeholderHeader || got.Headers["Accept"] != "a, b" {
		t.Errorf("headers = %v", got.Headers)
	}
	for _, name := range []string{"Accept-Encoding", "Connection", "Host", "Proxy-Authorization", "Content-Length"} {
		if _, there := got.Headers[name]; there {
			t.Errorf("Valet got the header %s", name)
		}
	}
}

func TestPlaceholderIsFoundAnywhere(t *testing.T) {
	tests := []struct{ name, url, body string }{
		{"query", "https://example.com/?k=%7B%7Bsecret%3AGITHUB_TOKEN%7D%7D", ""},
		{"body", "https://example.com/", "k={{secret:GITHUB_TOKEN}}"},
		{"binary body", "https://example.com/", "\xff{{secret:GITHUB_TOKEN}}"},
		{"path, which Valet will refuse", "https://example.com/%7B%7Bsecret%3AGITHUB_TOKEN%7D%7D", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.do(t, "POST", tt.url, tt.body)
			if len(f.broker.got) != 1 || len(f.realCalls) != 0 {
				t.Fatalf("%d requests to Valet and %d direct ones, want 1 and 0", len(f.broker.got), len(f.realCalls))
			}
		})
	}
}

// P7: without a placeholder, Valet is not involved.
func TestCatalogHostWithoutPlaceholderIsCalledDirectly(t *testing.T) {
	f := newFixture(t)
	f.realHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = io.WriteString(w, "raw bytes")
	}
	large := strings.Repeat("a", maxBody+10)
	resp, body := f.do(t, "PUT", "https://example.com/x%2Fy?a=1;b=2", large, "X-Forwarded-For", "1.2.3.4")
	if len(f.broker.got) != 0 || len(f.realCalls) != 1 {
		t.Fatalf("%d requests to Valet and %d direct ones, want 0 and 1", len(f.broker.got), len(f.realCalls))
	}
	if got := f.realCalls[0]; got.Method != "PUT" || got.RequestURI != "/x%2Fy?a=1;b=2" || got.Host != "example.com" || f.realBodies[0] != large {
		t.Errorf("the host saw %s %s on %s with %d bytes", got.Method, got.RequestURI, got.Host, len(f.realBodies[0]))
	}
	if body != "raw bytes" || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("the answer was changed: %q %v", body, resp.Header)
	}
}

// Small things that a tool may rely on, and one that it must be able to trust.
func TestDirectRequestsAreNotChanged(t *testing.T) {
	f := newFixture(t)
	f.realHandler = func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Valet-Error", "fake") }
	r, err := http.NewRequest("GET", "https://example.com/?", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "EXAMPLE.com:443"
	resp, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Valet-Error") != "" {
		t.Errorf("the command got %d %v", resp.StatusCode, resp.Header)
	}
	if got := f.realCalls[0].RequestURI; got != "/?" {
		t.Errorf("the host saw %q, want /?", got)
	}
}

// E6: a refusal or an outage reaches the command as an error. The destination
// is never called instead.
func TestNeverFallsBackToTheDestination(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"refused", &valet.Error{Status: 403, Code: "route_not_allowed", Detail: "no"}, 403, "route_not_allowed"},
		{"rate limited", &valet.Error{Status: 429, Code: "rate_limited", RetryAfter: 9 * time.Second}, 429, "rate_limited"},
		{"down", errors.New("connection refused"), 502, "valet_unreachable"},
		{"refused with a bad status", &valet.Error{Status: 200, Code: "odd"}, 400, "odd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.broker.err = tt.err
			resp, body := f.do(t, "GET", "https://example.com/", "", "Authorization", placeholderHeader)
			if resp.StatusCode != tt.wantStatus || resp.Header.Get("Valet-Error") != tt.wantCode || !strings.Contains(body, `"code":"`+tt.wantCode+`"`) {
				t.Errorf("the command got %d %v %s", resp.StatusCode, resp.Header, body)
			}
			if got := resp.Header.Get("Retry-After"); (got == "9") != (tt.wantStatus == 429) {
				t.Errorf("Retry-After = %q", got)
			}
			if len(f.realCalls) != 0 {
				t.Error("the destination was called directly")
			}
		})
	}
}

func TestRefusalsByTheHelper(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("me:{{secret:GITHUB_TOKEN}}"))
	tests := []struct {
		name   string
		body   string
		header []string
		status int
		code   string
	}{
		{"placeholder inside Basic", "", []string{"Authorization", basic}, 400, "placeholder_encoded"},
		{"upgrade", "", []string{"Connection", "Upgrade", "Upgrade", "websocket"}, 501, "upgrade_not_supported"},
		{"large body", strings.Repeat("a", maxBody+1), []string{"Authorization", placeholderHeader}, 413, "request_too_large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			resp, _ := f.do(t, "POST", "https://example.com/", tt.body, tt.header...)
			if resp.StatusCode != tt.status || resp.Header.Get("Valet-Error") != tt.code {
				t.Errorf("got %d %q, want %d %q", resp.StatusCode, resp.Header.Get("Valet-Error"), tt.status, tt.code)
			}
			if len(f.broker.got) != 0 || len(f.realCalls) != 0 {
				t.Error("the request was sent anyway")
			}
		})
	}

	t.Run("another Host header", func(t *testing.T) {
		f := newFixture(t)
		r, _ := http.NewRequest("GET", "https://example.com/", nil)
		r.Host = "evil.example"
		resp, err := f.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest || len(f.realCalls) != 0 {
			t.Errorf("status %d with %d direct requests", resp.StatusCode, len(f.realCalls))
		}
	})
}

// E1: loopback only, and nothing works without this run's password.
func TestHelperNeedsItsPassword(t *testing.T) {
	f := newFixture(t)
	if ip := f.ln.Addr().(*net.TCPAddr).IP; !ip.IsLoopback() {
		t.Fatalf("listens on %s", ip)
	}
	for name, auth := range map[string]string{
		"missing": "",
		"wrong":   "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("valet:wrong")) + "\r\n",
	} {
		conn, err := net.Dial("tcp", f.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"+auth+"Connection: close\r\n\r\n")
		answer, _ := io.ReadAll(conn)
		conn.Close()
		if !bytes.HasPrefix(answer, []byte("HTTP/1.1 407 ")) {
			t.Errorf("%s password: got %.40q, want 407", name, answer)
		}
	}
	other := newFixture(t)
	if other.password == f.password || len(f.password) < 20 {
		t.Error("the password is not random for each run")
	}
}

// E3: a host outside the catalog shows its own certificate, which proves that
// the helper did not open the tunnel. The same goes for another port.
func TestOtherHostsAreTunnelled(t *testing.T) {
	f := newFixture(t)
	proxyURL, _ := url.Parse(f.url())
	for _, target := range []string{"https://other.example/", "https://sub.example.com/", "https://example.com:8443/"} {
		var seen *x509.Certificate
		client := &http.Client{Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
				seen = cs.PeerCertificates[0]
				return nil
			}},
		}}
		resp, err := client.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		client.CloseIdleConnections()
		if !seen.Equal(f.real.Certificate()) {
			t.Errorf("%s: the command saw a certificate by %q", target, seen.Issuer.CommonName)
		}
	}
	if len(f.broker.got) != 0 {
		t.Error("a tunnelled request reached Valet")
	}
}

func TestPlainHTTPIsRefused(t *testing.T) {
	f := newFixture(t)
	resp, _ := f.do(t, "GET", "http://example.com/", "", "Authorization", placeholderHeader)
	if resp.StatusCode != http.StatusMethodNotAllowed || len(f.broker.got) != 0 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
