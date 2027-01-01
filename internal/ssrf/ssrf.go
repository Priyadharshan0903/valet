// Package ssrf is Valet's only way out to the internet. It makes sure a request
// can never reach an internal address, such as the cloud metadata service.
package ssrf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

// Resolver is the part of *net.Resolver that is used.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config holds what tests replace. The address checks always run: there is no
// setting that turns them off.
type Config struct {
	Log      *slog.Logger
	Resolver Resolver // nil: the system resolver
	RootCAs  *x509.CertPool

	// Dial is always called with a checked IP and port. nil: a normal TCP dial.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Transport is a guarded http.RoundTripper. It never follows a redirect (F4),
// because a RoundTripper makes exactly one request.
type Transport struct {
	cfg  Config
	base *http.Transport
}

var _ http.RoundTripper = (*Transport)(nil)

func New(cfg Config) *Transport {
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.Dial == nil {
		cfg.Dial = (&net.Dialer{}).DialContext
	}
	t := &Transport{cfg: cfg}
	t.base = &http.Transport{
		Proxy:                  nil, // F5: HTTPS_PROXY in the environment is ignored
		DialContext:            t.dial,
		TLSClientConfig:        &tls.Config{RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 256 << 10,
		DisableCompression:     true,
		ForceAttemptHTTP2:      true,
	}
	return t
}

func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := CheckURL(r.URL); err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(r)
}

// CheckURL applies the rules that need no DNS: https, port 443 and a host name
// that is not an IP address in disguise (F1).
func CheckURL(u *url.URL) error {
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
		return notAllowed("Only https on port 443 is allowed.")
	}
	if isIP(u.Hostname()) {
		return notAllowed("The host must be a name, not an IP address.")
	}
	return nil
}

// isIP also catches the old spellings that some resolvers accept, such as
// 2130706433, 0x7f.1 and 127.1: a real host name never ends in a number.
func isIP(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil || host == "" {
		return true
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	last := strings.ToLower(labels[len(labels)-1])
	if last == "" {
		return true
	}
	if hex, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") == ""
	}
	return strings.Trim(last, "0123456789") == ""
}

// dial resolves the host itself and connects to an address it has checked. The
// name is never resolved again, so a DNS answer that changes in between has no
// effect (F3). TLS still checks the certificate against the original name.
func (t *Transport) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := t.cfg.Resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("ssrf: resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("ssrf: %s has no address", host)
	}
	// One bad address refuses the host, even if the others are fine (F2).
	for _, ip := range ips {
		if !allowedIP(ip) {
			t.cfg.Log.Warn("destination refused", "host", host, "ip", ip.String())
			return nil, notAllowed("This host is not a public internet address.")
		}
	}
	var errs []error
	for i, ip := range ips {
		conn, err := t.dialOne(ctx, network, net.JoinHostPort(ip.Unmap().String(), port), len(ips)-i)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, fmt.Errorf("ssrf: connect to %s: %w", host, errors.Join(errs...))
}

// dialOne gives one of the addresses that are left its share of the time. An
// address that never answers, such as IPv6 on a broken network, must not use up
// the time of the one that would work.
func (t *Transport) dialOne(ctx context.Context, network, addr string, left int) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		share := max(time.Until(deadline)/time.Duration(left), time.Second)
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, share)
		defer cancel()
	}
	return t.cfg.Dial(ctx, network, addr)
}

func notAllowed(detail string) error {
	return problem.New(http.StatusForbidden, "destination_not_allowed", detail)
}
