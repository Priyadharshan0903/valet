// Package ssrftest makes a guarded transport that ends at a fake destination.
package ssrftest

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"github.com/Priyadharshan0903/valet/internal/ssrf"
)

// Host is a name in the certificate of httptest's TLS server.
const Host = "example.com"

// Resolver says that every name has this one IP address.
type Resolver string

func (r Resolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(string(r))}, nil
}

// Transport is the real guarded transport. Every name resolves to a public
// address, and only the last step, the TCP dial, goes to srv.
func Transport(srv *httptest.Server, log *slog.Logger) *ssrf.Transport {
	return ssrf.New(ssrf.Config{
		Log: log, Resolver: Resolver("140.82.112.6"),
		RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
}
