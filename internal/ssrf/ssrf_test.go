package ssrf

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

func TestEveryBlockedRangeIsRefused(t *testing.T) {
	for _, prefix := range blockedPrefixes {
		first := prefix.Masked().Addr()
		last := lastAddr(prefix)
		if allowedIP(first) {
			t.Errorf("first address %s of %s is allowed", first, prefix)
		}
		if allowedIP(last) {
			t.Errorf("last address %s of %s is allowed", last, prefix)
		}
	}
}

func TestPublicNeighboursAreAllowed(t *testing.T) {
	for _, s := range []string{
		"1.0.0.1",
		"8.8.8.8",
		"11.0.0.1",
		"93.184.216.34",
		"100.128.0.1",
		"172.32.0.1",
		"192.0.1.1",
		"192.169.0.1",
		"198.20.0.1",
		"223.255.255.255",
		"64:ff9b:2::1",
		"2001:1::1",
		"2003::1",
		"2606:4700:4700::1111",
	} {
		if !allowedIP(netip.MustParseAddr(s)) {
			t.Errorf("public address %s is refused", s)
		}
	}
}

func TestBlockedForms(t *testing.T) {
	for _, s := range []string{
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:192.168.1.1",
		"64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
		"64:ff9b::7f00:1",    // NAT64 of 127.0.0.1
		"2002:a9fe:a9fe::1",  // 6to4 of 169.254.169.254
		"2002:7f00:1::",      // 6to4 of 127.0.0.1
		"::",
		"::1",
		"fd00:ec2::254",
		"fe80::1%eth0",
		"::ffff:0:0", // IPv4-mapped prefix itself
	} {
		if allowedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s is allowed", s)
		}
	}
	if allowedIP(netip.Addr{}) {
		t.Error("an invalid address is allowed")
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		raw := addr.As4()
		for i := range raw {
			keep := bits - i*8
			switch {
			case keep >= 8:
			case keep <= 0:
				raw[i] = 0xff
			default:
				raw[i] |= byte(0xff >> keep)
			}
		}
		return netip.AddrFrom4(raw)
	}
	raw := addr.As16()
	for i := range raw {
		keep := bits - i*8
		switch {
		case keep >= 8:
		case keep <= 0:
			raw[i] = 0xff
		default:
			raw[i] |= byte(0xff >> keep)
		}
	}
	return netip.AddrFrom16(raw)
}

func TestCheckURL(t *testing.T) {
	tests := []struct {
		raw string
		ok  bool
	}{
		{"https://api.github.com/", true},
		{"https://api.github.com:443/", true},
		{"https://123.example/", true},
		{"https://0xabc.example/", true},
		{"http://api.github.com/", false},
		{"ftp://api.github.com/", false},
		{"https://api.github.com:8443/", false},
		{"https://127.0.0.1/", false},
		{"https://[::1]/", false},
		{"https://[::ffff:127.0.0.1]/", false},
		{"https://2130706433/", false},
		{"https://0x7f000001/", false},
		{"https://0x7f.0.0.1/", false},
		{"https://0177.0.0.1/", false},
		{"https://127.1/", false},
		{"https://127.0.0.1./", false},
		{"https:///path", false},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckURL(u); (err == nil) != tt.ok {
			t.Errorf("CheckURL(%s) = %v, want ok = %v", tt.raw, err, tt.ok)
		}
	}
}

type countingResolver struct {
	calls int
	addrs []netip.Addr
}

func (r *countingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls++
	return r.addrs, nil
}

func TestRoundTripRejectsBadURLsBeforeResolving(t *testing.T) {
	resolver := &countingResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}
	tr := New(Config{Resolver: resolver})
	for _, raw := range []string{
		"http://api.example/",
		"https://api.example:8443/",
		"https://127.0.0.1/",
		"https://2130706433/",
	} {
		req, err := http.NewRequest("GET", raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tr.RoundTrip(req)
		var p *problem.Problem
		if !errors.As(err, &p) || p.Code != "destination_not_allowed" {
			t.Errorf("%s: err = %v, want destination_not_allowed", raw, err)
		}
	}
	if resolver.calls != 0 {
		t.Errorf("resolver was called %d times for refused URLs", resolver.calls)
	}
}

type fakeResolver struct {
	mu      sync.Mutex
	answers [][]string
	calls   int
}

func (r *fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	answer := r.answers[min(r.calls, len(r.answers)-1)]
	r.calls++
	out := make([]netip.Addr, len(answer))
	for i, s := range answer {
		out[i] = netip.MustParseAddr(s)
	}
	return out, nil
}

type fixture struct {
	*Transport
	srv      *httptest.Server
	resolver *fakeResolver
	logs     bytes.Buffer
	mu       sync.Mutex
	dialled  []string
}

func newFixture(t *testing.T, certHost string, h http.HandlerFunc, answers ...[]string) *fixture {
	t.Helper()
	if len(answers) == 0 {
		answers = [][]string{{"93.184.216.34"}}
	}
	srv, roots := testTLSServer(t, certHost, h)
	f := &fixture{srv: srv, resolver: &fakeResolver{answers: answers}}
	f.Transport = New(Config{
		Log:      slog.New(slog.NewTextHandler(&f.logs, nil)),
		Resolver: f.resolver,
		RootCAs:  roots,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			f.mu.Lock()
			f.dialled = append(f.dialled, addr)
			f.mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	t.Cleanup(f.CloseIdleConnections)
	return f
}

func (f *fixture) dialledAddrs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dialled...)
}

func testTLSServer(t *testing.T, host string, h http.Handler) (*httptest.Server, *x509.CertPool) {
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

func TestMixedPublicAndPrivateAnswersAreRejected(t *testing.T) {
	f := newFixture(t, "api.example", func(http.ResponseWriter, *http.Request) {
		t.Error("the destination was called")
	}, []string{"93.184.216.34", "10.0.0.5"})
	client := &http.Client{Transport: f, CheckRedirect: f.CheckRedirect}
	_, err := client.Get("https://api.example/")
	var p *problem.Problem
	if !errors.As(err, &p) || p.Code != "destination_not_allowed" {
		t.Fatalf("err = %v, want destination_not_allowed", err)
	}
	if dialled := f.dialledAddrs(); len(dialled) != 0 {
		t.Fatalf("dialled %v, want no dial", dialled)
	}
	if !strings.Contains(f.logs.String(), "10.0.0.5") {
		t.Error("the refused address was not logged")
	}
}

func TestRebindingPrivateAnswerIsNeverDialled(t *testing.T) {
	f := newFixture(t, "api.example", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}, []string{"93.184.216.34"}, []string{"127.0.0.1"})
	client := &http.Client{Transport: f, CheckRedirect: f.CheckRedirect}

	resp, err := client.Get("https://api.example/")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	f.CloseIdleConnections()

	_, err = client.Get("https://api.example/")
	var p *problem.Problem
	if !errors.As(err, &p) || p.Code != "destination_not_allowed" {
		t.Fatalf("second request err = %v, want destination_not_allowed", err)
	}
	dialled := f.dialledAddrs()
	if len(dialled) != 1 || dialled[0] != "93.184.216.34:443" {
		t.Fatalf("dialled = %v, want only the checked public address", dialled)
	}
	if f.resolver.calls < 2 {
		t.Fatalf("resolver calls = %d, want at least 2", f.resolver.calls)
	}
}

func TestTLSVerifiesOriginalHostname(t *testing.T) {
	f := newFixture(t, "example.com", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	client := &http.Client{Transport: f, CheckRedirect: f.CheckRedirect}
	if _, err := client.Get("https://other.example/"); err == nil {
		t.Fatal("a certificate for another host name was accepted")
	}
}

func TestTLSUsesOriginalServerName(t *testing.T) {
	f := newFixture(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != "api.example" {
			t.Errorf("SNI = %q, want api.example", r.TLS.ServerName)
		}
		if r.Host != "api.example" {
			t.Errorf("Host = %q, want api.example", r.Host)
		}
		_, _ = io.WriteString(w, "ok")
	})
	client := &http.Client{Transport: f, CheckRedirect: f.CheckRedirect}
	resp, err := client.Get("https://api.example/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestRedirectToMetadataIsNotFollowed(t *testing.T) {
	f := newFixture(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	client := &http.Client{Transport: f, CheckRedirect: f.CheckRedirect}
	resp, err := client.Get("https://api.example/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if dialled := f.dialledAddrs(); len(dialled) != 1 || dialled[0] != "93.184.216.34:443" {
		t.Fatalf("dialled = %v, want only the first public host", dialled)
	}
}

func TestTransportSettings(t *testing.T) {
	tr := New(Config{})
	if tr.base.Proxy != nil {
		t.Error("Transport.Proxy must be nil")
	}
	if tr.base.TLSHandshakeTimeout != 5*time.Second || tr.base.ResponseHeaderTimeout != 10*time.Second {
		t.Errorf("timeouts = TLS %v, headers %v", tr.base.TLSHandshakeTimeout, tr.base.ResponseHeaderTimeout)
	}
}

func TestDialTimeout(t *testing.T) {
	tr := New(Config{
		Resolver: &countingResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}},
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("dial timeout returned no error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("dial timeout took %v, want the request deadline", elapsed)
	}
}
