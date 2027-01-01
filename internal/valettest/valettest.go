// Package valettest runs the real server in a test, in front of a fake
// destination called example.com.
package valettest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/server"
	"github.com/Priyadharshan0903/valet/internal/ssrf/ssrftest"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// RealKey is the value of the secret GITHUB_TOKEN, which may only be used for
// GET https://example.com/user.
const RealKey = "ghp_TESTONLY000000000000000000000000000"

// Request is what arrived at Valet.
type Request struct {
	Method, Path string
	Header       http.Header
	Body         string
}

// Server is a running Valet that keeps everything in memory.
type Server struct {
	*server.Server
	URL string

	mu       sync.Mutex
	requests []Request
}

// Start runs Valet until the test ends.
func Start(t *testing.T, destination http.HandlerFunc) *Server {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewTLSServer(destination)
	t.Cleanup(upstream.Close)

	// The public URL must be known before the routes exist, because tokens and
	// proofs are bound to it.
	front := httptest.NewUnstartedServer(nil)
	public := &url.URL{Scheme: "http", Host: front.Listener.Addr().String()}
	log := slog.New(slog.DiscardHandler)
	s := &Server{URL: public.String(), Server: server.New(server.Options{
		Config: config.Config{Env: config.EnvDev, Local: true, PublicURL: public},
		Log:    log, Keys: keys, Transport: ssrftest.Transport(upstream, log),
	})}
	front.Config.Handler = s.record(s.Handler())
	front.Start()
	t.Cleanup(front.Close)

	s.SetSecret(t, "GITHUB_TOKEN", RealKey, vault.Policy{AllowedHosts: []string{ssrftest.Host}, AllowedRoutes: []string{"GET /user"}})
	return s
}

func (s *Server) SetSecret(t *testing.T, name, value string, p vault.Policy) {
	t.Helper()
	p, err := p.Checked()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Secrets.Set(context.Background(), name, []byte(value), &p); err != nil {
		t.Fatal(err)
	}
}

// Register adds a client that may use GITHUB_TOKEN.
func (s *Server) Register(t *testing.T, name string, key ed25519.PublicKey) clients.Client {
	t.Helper()
	c, err := s.Clients.Create(context.Background(), name, key, clients.Scope{Secrets: []string{"GITHUB_TOKEN"}, RateLimitPerMin: 600})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Requests returns everything that Valet received so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, Request{r.Method, r.URL.Path, r.Header.Clone(), string(body)})
		s.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}
