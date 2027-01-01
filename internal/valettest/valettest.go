// Package valettest runs the real server in a test, in front of a fake
// destination called example.com.
package valettest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/login"
	"github.com/Priyadharshan0903/valet/internal/login/logintest"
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
	URI          string // the path and query as they were sent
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
	s := start(t, "127.0.0.1:0", "http://localhost:5173", destination)
	s.SetSecret(t, "GITHUB_TOKEN", RealKey, vault.Policy{AllowedHosts: []string{ssrftest.Host}, AllowedRoutes: []string{"GET /user"}})
	return s
}

// OwnerID is the GitHub account that may sign in to the dashboard.
const OwnerID = 4242

// StartDashboard runs Valet at addr with a dashboard at the address given.
// Signing in goes to a fake GitHub, which agrees at once.
func StartDashboard(t *testing.T, addr, dashboard string) *Server {
	t.Helper()
	return start(t, addr, dashboard, nil)
}

func start(t *testing.T, addr, dashboard string, destination http.Handler) *Server {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}

	// The public URL must be known before the routes exist, because tokens and
	// proofs are bound to it.
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	public := &url.URL{Scheme: "http", Host: listener.Addr().String()}
	app, err := url.Parse(dashboard)
	if err != nil {
		t.Fatal(err)
	}
	github := &logintest.GitHub{UserID: OwnerID}
	page := httptest.NewServer(github)
	t.Cleanup(page.Close)
	if destination == nil {
		destination = github
		public.Host = "localhost:" + public.Port() // the same site as the dashboard
	}
	upstream := httptest.NewTLSServer(destination)
	t.Cleanup(upstream.Close)

	log := slog.New(slog.DiscardHandler)
	srv, err := server.New(server.Options{
		Config: config.Config{Env: config.EnvDev, Local: true, PublicURL: public, Login: &config.Login{
			Domain: app.Hostname(), Dashboard: app, Callback: public.JoinPath(config.CallbackPath),
			GitHubClientID: logintest.ClientID, GitHubOwnerID: OwnerID,
		}},
		Log: log, Keys: keys, Transport: ssrftest.Transport(upstream, log),
		ClientSecret: func(context.Context) (string, error) { return logintest.ClientSecret, nil },
		GitHub:       login.GitHub{AuthURL: page.URL + "/authorize", TokenURL: "https://example.com/token", UserURL: "https://example.com/user"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{URL: public.String(), Server: srv}
	front := httptest.NewUnstartedServer(s.record(s.Handler()))
	_ = front.Listener.Close()
	front.Listener = listener
	front.Start()
	t.Cleanup(front.Close)
	return s
}

func (s *Server) SetSecret(t *testing.T, name, value string, p vault.Policy) {
	t.Helper()
	p, err := p.Checked()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Secrets.Set(context.Background(), name, []byte(value), &p, vault.AnyRevision); err != nil {
		t.Fatal(err)
	}
}

// Decide answers the next request that waits for approval, as the owner would.
func (s *Server) Decide(t *testing.T, approve bool) {
	t.Helper()
	ctx := context.Background()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		all, err := s.Approvals.List(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		for _, a := range all {
			if a.Status == approval.Pending {
				if _, err := s.Approvals.Decide(ctx, a.ID, approve); err != nil {
					t.Error(err)
				}
				return
			}
		}
	}
	t.Error("no request asked for approval")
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
		s.requests = append(s.requests, Request{r.Method, r.URL.Path, r.RequestURI, r.Header.Clone(), string(body)})
		s.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}
