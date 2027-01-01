package runner

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// helper is the CONNECT proxy that the command talks to.
type helper struct {
	broker   Broker
	ca       *authority
	password string
	ln       net.Listener
	srv      *http.Server
	inner    *http.Server // serves the decrypted connections to catalog hosts
	conns    *connListener
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	direct   http.RoundTripper // requests to a catalog host without a placeholder
	cancel   context.CancelFunc
}

// startHelper listens on a random loopback port (E1).
func startHelper(ctx context.Context, broker Broker, ca *authority) (*helper, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	h := &helper{
		broker: broker, ca: ca, password: rand.Text(), ln: ln, conns: newConnListener(ln.Addr()), cancel: cancel,
		dial: (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		direct: &http.Transport{
			Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second,
		},
	}
	quiet := log.New(io.Discard, "", 0) // a tool that hangs up is not worth a line in its own terminal
	base := func(net.Listener) context.Context { return ctx }
	h.srv = &http.Server{Handler: http.HandlerFunc(h.serveProxy), ReadHeaderTimeout: 30 * time.Second, ErrorLog: quiet, BaseContext: base}
	h.inner = &http.Server{Handler: http.HandlerFunc(h.serveCatalogHost), ReadHeaderTimeout: 30 * time.Second, ErrorLog: quiet, BaseContext: base}
	go func() { _ = h.srv.Serve(ln) }()
	go func() { _ = h.inner.Serve(h.conns) }()
	return h, nil
}

func (h *helper) close() {
	h.cancel()
	_ = h.srv.Close()
	_ = h.inner.Close()
	if t, ok := h.direct.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
}

// url is the value of HTTPS_PROXY. The password is new for each run.
func (h *helper) url() string {
	return (&url.URL{Scheme: "http", User: url.UserPassword("valet", h.password), Host: h.ln.Addr().String()}).String()
}

func (h *helper) authorized(r *http.Request) bool {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("valet:"+h.password))
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(want)) == 1
}

func (h *helper) serveProxy(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="valet"`)
		http.Error(w, "valetctl run: wrong proxy password", http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "valetctl run: only https is supported", http.StatusMethodNotAllowed)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "valetctl run: bad CONNECT target", http.StatusBadRequest)
		return
	}
	host = strings.ToLower(host)
	if h.ca.hosts[host] && port == "443" {
		h.intercept(w, host)
		return
	}
	h.tunnel(w, r, net.JoinHostPort(host, port))
}

// tunnel connects the command to a host outside the catalog and copies bytes
// both ways. TLS stays between the command and that host (E3).
func (h *helper) tunnel(w http.ResponseWriter, r *http.Request, addr string) {
	up, err := h.dial(r.Context(), "tcp", addr)
	if err != nil {
		http.Error(w, "valetctl run: cannot connect to "+addr, http.StatusBadGateway)
		return
	}
	defer up.Close()
	down, err := accept(w)
	if err != nil {
		return
	}
	defer down.Close()
	go func() {
		<-r.Context().Done() // the run is over
		_ = up.Close()
		_ = down.Close()
	}()

	done := make(chan struct{})
	go func() {
		copyHalf(up, down)
		close(done)
	}()
	copyHalf(down, up)
	<-done
}

// copyHalf copies until src ends and then tells dst that no more will come.
func copyHalf(dst, src net.Conn) {
	_, _ = io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}

// intercept ends the command's TLS here, with a certificate from this run's CA,
// and hands the connection to serveCatalogHost.
func (h *helper) intercept(w http.ResponseWriter, host string) {
	leaf, err := h.ca.leaf(host)
	if err != nil {
		http.Error(w, "valetctl run: "+err.Error(), http.StatusInternalServerError)
		return
	}
	conn, err := accept(w)
	if err != nil {
		return
	}
	h.conns.add(&catalogConn{host: host, Conn: tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})})
}

// accept answers a CONNECT with 200 and takes over the connection.
func accept(w http.ResponseWriter) (net.Conn, error) {
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "valetctl run: cannot take over the connection", http.StatusInternalServerError)
		return nil, err
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if buf.Reader.Buffered() > 0 { // the command did not wait for the 200
		return &bufferedConn{Conn: conn, r: buf.Reader}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite lets copyHalf end one direction and keep the other open.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// catalogConn remembers which host the command asked for in its CONNECT.
type catalogConn struct {
	net.Conn
	host string
}

// RemoteAddr carries the host to the handler in http.Request.RemoteAddr. The
// real address is always the command itself.
func (c *catalogConn) RemoteAddr() net.Addr { return hostAddr(c.host) }

type hostAddr string

func (hostAddr) Network() string  { return "valet" }
func (a hostAddr) String() string { return string(a) }

// connListener feeds taken-over connections to an http.Server.
type connListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
}

func newConnListener(addr net.Addr) *connListener {
	return &connListener{addr: addr, ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *connListener) add(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.done:
		_ = c.Close()
	}
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *connListener) Close() error {
	select {
	case <-l.done:
		return errors.New("already closed")
	default:
		close(l.done)
		return nil
	}
}

func (l *connListener) Addr() net.Addr { return l.addr }
