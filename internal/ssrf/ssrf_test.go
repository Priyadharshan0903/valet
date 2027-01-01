package ssrf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

const publicIP = "140.82.112.6"

// F2: the first and last address of each range, and the public neighbours.
func TestBlockedRanges(t *testing.T) {
	tests := []struct {
		first, last string
		neighbours  []string // public addresses right outside the range
	}{
		{"0.0.0.0", "0.255.255.255", []string{"1.0.0.0"}},
		{"10.0.0.0", "10.255.255.255", []string{"9.255.255.255", "11.0.0.0"}},
		{"100.64.0.0", "100.127.255.255", []string{"100.63.255.255", "100.128.0.0"}},
		{"127.0.0.0", "127.255.255.255", []string{"126.255.255.255", "128.0.0.0"}},
		{"169.254.0.0", "169.254.255.255", []string{"169.253.255.255", "169.255.0.0"}},
		{"172.16.0.0", "172.31.255.255", []string{"172.15.255.255", "172.32.0.0"}},
		{"192.0.0.0", "192.0.0.255", []string{"191.255.255.255", "192.0.1.0"}},
		{"192.168.0.0", "192.168.255.255", []string{"192.167.255.255", "192.169.0.0"}},
		{"198.18.0.0", "198.19.255.255", []string{"198.17.255.255", "198.20.0.0"}},
		{"224.0.0.0", "239.255.255.255", []string{"223.255.255.255"}},
		{"240.0.0.0", "255.255.255.255", nil},
		{"::", "::ffff:ffff", nil},
		{"64:ff9b::", "64:ff9b::ffff:ffff", nil},
		{"64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", nil},
		{"2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff", []string{"2001:1::", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}},
		{"2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"2003::", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}},
		{"fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}},
		{"fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil},
		{"fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil},
		{"ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil},
	}
	if len(tests) != len(blocked) {
		t.Fatalf("%d ranges are tested but %d are blocked", len(tests), len(blocked))
	}
	for i, tt := range tests {
		first, last := netip.MustParseAddr(tt.first), netip.MustParseAddr(tt.last)
		if blocked[i].Masked().Addr() != first || !blocked[i].Contains(last) || (last.Next().IsValid() && blocked[i].Contains(last.Next())) {
			t.Errorf("%s to %s is not range %s", first, last, blocked[i])
		}
		bad := []netip.Addr{first, last}
		if first.Is4() { // the same addresses, written as IPv4-mapped IPv6
			bad = append(bad, netip.AddrFrom16(first.As16()), netip.AddrFrom16(last.As16()))
		}
		for _, ip := range bad {
			if allowedIP(ip) {
				t.Errorf("%s is allowed", ip)
			}
		}
		for _, n := range tt.neighbours {
			if !allowedIP(netip.MustParseAddr(n)) {
				t.Errorf("the public address %s is blocked", n)
			}
		}
	}
	for _, ip := range []string{publicIP, "2606:50c0:8000::153", "::ffff:140.82.112.6"} {
		if !allowedIP(netip.MustParseAddr(ip)) {
			t.Errorf("the public address %s is blocked", ip)
		}
	}
	for _, ip := range []string{
		"64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
		"2002:a9fe:a9fe::1",  // 6to4 of 169.254.169.254
		"fd00:ec2::254",      // AWS metadata over IPv6
		"fe80::1%eth0",
	} {
		if allowedIP(netip.MustParseAddr(ip)) {
			t.Errorf("%s is allowed", ip)
		}
	}
	if allowedIP(netip.Addr{}) {
		t.Error("an invalid address is allowed")
	}
}

func TestCheckURL(t *testing.T) {
	tests := []struct {
		url string
		ok  bool
	}{
		{"https://api.github.com/", true},
		{"https://api.github.com:443/", true},
		{"https://1password.com/", true},
		{"https://0xabc.example/", true},
		{"http://api.github.com/", false},
		{"https://api.github.com:8443/", false},
		{"ftp://api.github.com/", false},
		{"https://127.0.0.1/", false},
		{"https://[::1]/", false},
		{"https://[::ffff:127.0.0.1]/", false},
		{"https://2130706433/", false}, // 127.0.0.1 as one number
		{"https://0x7f000001/", false},
		{"https://0x7f.0.0.1/", false},
		{"https://0177.0.0.1/", false},
		{"https://127.1/", false},
		{"https://127.0.0.1./", false},
		{"https:///path", false},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.url)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckURL(u); (err == nil) != tt.ok {
			t.Errorf("CheckURL(%s) = %v, want ok = %v", tt.url, err, tt.ok)
		}
	}
}

// fakeResolver gives the next answer on each lookup, then repeats the last.
type fakeResolver struct {
	mu      sync.Mutex
	answers [][]string
	lookups int
}

func (r *fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.answers[min(r.lookups, len(r.answers)-1)]
	r.lookups++
	ips := make([]netip.Addr, len(a))
	for i, s := range a {
		ips[i] = netip.MustParseAddr(s)
	}
	return ips, nil
}

// fixture is a guarded transport to a local TLS server. The resolver answers
// with public addresses and only the dialer is redirected, so every check runs.
type fixture struct {
	*Transport
	dialled []string
	logs    bytes.Buffer
}

func newFixture(t *testing.T, h http.HandlerFunc, answers ...[]string) *fixture {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	f := &fixture{}
	f.Transport = New(Config{
		Log:      slog.New(slog.NewTextHandler(&f.logs, nil)),
		Resolver: &fakeResolver{answers: answers},
		RootCAs:  srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			f.dialled = append(f.dialled, addr)
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	t.Cleanup(f.base.CloseIdleConnections)
	return f
}

// httptest's certificate is valid for this name.
const certHost = "https://example.com/"

func (f *fixture) get(t *testing.T, url string) (*http.Response, error) {
	t.Helper()
	r, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.RoundTrip(r)
	if err == nil {
		t.Cleanup(func() { resp.Body.Close() })
	}
	return resp, err
}

func isNotAllowed(err error) bool {
	p, ok := errors.AsType[*problem.Problem](err)
	return ok && p.Code == "destination_not_allowed"
}

func hello(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }

func TestDialsTheCheckedAddress(t *testing.T) {
	f := newFixture(t, hello, []string{publicIP})
	resp, err := f.get(t, certHost)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := io.ReadAll(resp.Body); string(body) != "hello" {
		t.Fatalf("body = %q", body)
	}
	if !slices.Equal(f.dialled, []string{publicIP + ":443"}) {
		t.Fatalf("dialled %v, want the checked IP", f.dialled)
	}
}

func TestRefusesInternalAnswers(t *testing.T) {
	tests := []struct {
		name   string
		answer []string
	}{
		{"metadata service", []string{"169.254.169.254"}},
		{"loopback", []string{"127.0.0.1"}},
		{"mapped IPv6", []string{"::ffff:10.0.0.1"}},
		{"public first, private second", []string{publicIP, "10.0.0.1"}},
		{"private first, public second", []string{"10.0.0.1", publicIP}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, hello, tt.answer)
			_, err := f.get(t, certHost)
			if !isNotAllowed(err) {
				t.Fatalf("err = %v, want destination_not_allowed", err)
			}
			if len(f.dialled) != 0 {
				t.Fatalf("dialled %v", f.dialled)
			}
			for _, ip := range tt.answer {
				if strings.Contains(err.Error(), ip) {
					t.Fatalf("the error reveals the address: %v", err)
				}
			}
			if !strings.Contains(f.logs.String(), "destination refused") {
				t.Fatal("the refusal was not logged")
			}
		})
	}
}

// F3: the first answer is public, every later one is private. The private one
// is never dialled, and one request resolves the name only once.
func TestDNSRebinding(t *testing.T) {
	f := newFixture(t, hello, []string{publicIP}, []string{"127.0.0.1"})
	if _, err := f.get(t, certHost); err != nil {
		t.Fatal(err)
	}
	if n := f.cfg.Resolver.(*fakeResolver).lookups; n != 1 {
		t.Fatalf("the name was resolved %d times for one request", n)
	}
	// The first connection is still busy, so the second request needs a new one.
	if _, err := f.get(t, certHost); !isNotAllowed(err) {
		t.Fatalf("err = %v, want destination_not_allowed", err)
	}
	for _, addr := range f.dialled {
		if addr != publicIP+":443" {
			t.Fatalf("dialled %s", addr)
		}
	}
}

func TestRedirectToMetadataIsNotFollowed(t *testing.T) {
	calls := 0
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}, []string{publicIP})
	resp, err := f.get(t, certHost)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound || calls != 1 || len(f.dialled) != 1 {
		t.Fatalf("status %d, %d calls, dialled %v", resp.StatusCode, calls, f.dialled)
	}
}

func TestCertificateForAnotherNameFails(t *testing.T) {
	f := newFixture(t, hello, []string{publicIP})
	if _, err := f.get(t, "https://api.github.com/"); err == nil {
		t.Fatal("a certificate for another host was accepted")
	}
}

// F5, and the check that RoundTrip itself refuses bad URLs before any lookup.
func TestIgnoresEnvironmentProxyAndChecksTheURL(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	f := newFixture(t, hello, []string{publicIP})
	if _, err := f.get(t, certHost); err != nil {
		t.Fatalf("the environment proxy was used: %v", err)
	}
	for _, u := range []string{"http://example.com/", "https://example.com:8443/", "https://127.0.0.1/"} {
		if _, err := f.get(t, u); !isNotAllowed(err) {
			t.Errorf("%s: err = %v, want destination_not_allowed", u, err)
		}
	}
}

func TestTimeouts(t *testing.T) {
	f := newFixture(t, hello, []string{publicIP})
	if f.base.TLSHandshakeTimeout != 5*time.Second || f.base.ResponseHeaderTimeout != 10*time.Second {
		t.Errorf("TLS %v, headers %v; want 5 s and 10 s", f.base.TLSHandshakeTimeout, f.base.ResponseHeaderTimeout)
	}

	// The dial gets 5 s, also when the caller allows more.
	f.cfg.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		deadline, ok := ctx.Deadline()
		if left := time.Until(deadline); !ok || left > 5*time.Second || left < 4*time.Second {
			t.Errorf("the dial has %v left, want about 5 s", left)
		}
		return nil, context.DeadlineExceeded
	}
	if _, err := f.get(t, certHost); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want a timeout", err)
	}
}

// An address that never answers must leave time for the next one.
func TestSecondAddressGetsItsChance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := New(Config{
			Log:      slog.New(slog.DiscardHandler),
			Resolver: &fakeResolver{answers: [][]string{{"2606:4700::1111", publicIP}}},
			Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
				if addr == publicIP+":443" && ctx.Err() == nil {
					return &net.TCPConn{}, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})
		start := time.Now()
		if _, err := tr.dial(t.Context(), "tcp", "example.com:443"); err != nil || time.Since(start) >= 5*time.Second {
			t.Errorf("after %v: %v, want a connection to the second address", time.Since(start), err)
		}
	})
}

func TestSlowHeadersTimeOut(t *testing.T) {
	release := make(chan struct{})
	f := newFixture(t, func(http.ResponseWriter, *http.Request) { <-release }, []string{publicIP})
	t.Cleanup(func() { close(release) })
	f.base.ResponseHeaderTimeout = 50 * time.Millisecond
	_, err := f.get(t, certHost)
	if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() {
		t.Fatalf("err = %v, want a timeout", err)
	}
}
