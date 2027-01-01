// Package ssrf is the guarded outbound path for Valet. It refuses internal
// destinations and connects only to the IP address it checked.
package ssrf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

const (
	dialTimeout    = 5 * time.Second
	tlsTimeout     = 5 * time.Second
	headersTimeout = 10 * time.Second
	totalTimeout   = 25 * time.Second
)

// Resolver is the DNS lookup part used by Transport.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config holds the dependencies that tests replace. No setting turns the
// address checks off.
type Config struct {
	Log      *slog.Logger
	Resolver Resolver
	RootCAs  *x509.CertPool

	// Dial receives an already checked IP address and port.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Transport is a guarded http.RoundTripper. It resolves each host itself,
// refuses the request if any answer is blocked, and dials the checked IP.
type Transport struct {
	log      *slog.Logger
	resolver Resolver
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	base     *http.Transport
}

var _ http.RoundTripper = (*Transport)(nil)

// New builds a guarded transport.
func New(cfg Config) *Transport {
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dial := cfg.Dial
	if dial == nil {
		dialer := &net.Dialer{Timeout: dialTimeout}
		dial = dialer.DialContext
	}
	t := &Transport{log: log, resolver: resolver, dial: dial}
	t.base = &http.Transport{
		Proxy: nil, // F5: never use a proxy from the environment
		// The dialer resolves and checks the address before it connects.
		DialContext: t.dialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:    cfg.RootCAs,
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout:    tlsTimeout,
		ResponseHeaderTimeout:  headersTimeout,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 256 << 10,
		DisableCompression:     true,
		ForceAttemptHTTP2:      true,
	}
	return t
}

// RoundTrip checks the URL, applies a total deadline and runs one request.
// It never follows a redirect; the caller receives the 3xx response.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := CheckURL(req.URL); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	ctx, cancel := context.WithTimeout(req.Context(), totalTimeout)
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelBody{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// CheckRedirect returns http.ErrUseLastResponse so a client built around this
// transport never follows a redirect (F4).
func (t *Transport) CheckRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// CloseIdleConnections releases pooled connections.
func (t *Transport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// CheckURL applies the rules that need no DNS: https, port 443 and a host name
// that is not an IP address in any spelling (F1).
func CheckURL(u *url.URL) error {
	if u == nil {
		return notAllowed("Only https on port 443 is allowed.")
	}
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
		return notAllowed("Only https on port 443 is allowed.")
	}
	if isIPAddress(u.Hostname()) {
		return notAllowed("The host must be a name, not an IP address.")
	}
	return nil
}

// isIPAddress also catches old IPv4 spellings such as 2130706433, 0x7f.1,
// 0177.0.0.1 and 127.1 that some resolvers accept.
func isIPAddress(host string) bool {
	if host == "" {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return true
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return true
	}
	labels := strings.Split(trimmed, ".")
	if len(labels) > 4 {
		return false
	}
	for _, label := range labels {
		if !isIPv4Number(label) {
			return false
		}
	}
	return true
}

func isIPv4Number(label string) bool {
	if label == "" {
		return false
	}
	lower := strings.ToLower(label)
	if rest, ok := strings.CutPrefix(lower, "0x"); ok {
		return rest != "" && strings.Trim(rest, "0123456789abcdef") == ""
	}
	digits := "0123456789"
	if len(lower) > 1 && lower[0] == '0' {
		digits = "01234567"
	}
	return strings.Trim(lower, digits) == ""
}

// dialContext resolves the host, refuses the request if any answer is blocked
// (F2), and connects to a checked IP (F3). TLS verification still uses the
// original host name through the base transport's TLS handshake.
func (t *Transport) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	// F1: the proxy and CheckURL already require 443; keep the transport safe
	// when it is used on its own.
	if port != "443" {
		return nil, notAllowed("Only https on port 443 is allowed.")
	}

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	ips, err := t.resolver.LookupNetIP(dialCtx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("ssrf: resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("ssrf: %s has no addresses", host)
	}
	for _, ip := range ips {
		if !allowedIP(ip) {
			t.log.Warn("destination refused", "host", host, "ip", ip.String())
			return nil, notAllowed("The destination is not a public internet address.")
		}
	}

	var errs []error
	for _, ip := range ips {
		checked := ip.Unmap().WithZone("")
		conn, dialErr := t.dial(dialCtx, network, net.JoinHostPort(checked.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		errs = append(errs, dialErr)
		if dialCtx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		return nil, dialCtx.Err()
	}
	return nil, fmt.Errorf("ssrf: connect %s: %w", host, errors.Join(errs...))
}

func notAllowed(detail string) error {
	return problem.New(http.StatusForbidden, "destination_not_allowed", detail)
}
