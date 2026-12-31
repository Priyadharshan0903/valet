package valet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// server is the real token endpoint. It keeps every request body, so a test can
// check that the private key was never sent.
type server struct {
	*httptest.Server
	registry *clients.Registry
	mu       sync.Mutex
	bodies   []string
}

func newServer(t *testing.T) *server {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	s := &server{registry: clients.NewRegistry(table.New[clients.Client](nil, clients.Table), time.Now)}
	var tokens http.Handler
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.bodies = append(s.bodies, string(raw))
		s.mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		tokens.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	tokens = auth.NewTokens(auth.TokensConfig{
		PublicURL: u, Keys: keys, Clients: s.registry, Admin: table.New[auth.SealedKey](nil, auth.AdminTable),
		Replays: table.New[auth.JTI](nil, auth.ReplayTable), Denylist: table.New[auth.JTI](nil, auth.DenylistTable),
		Log: slog.New(slog.DiscardHandler), Now: time.Now,
	})
	return s
}

func newTestClient(t *testing.T, s *server) *Client {
	t.Helper()
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := s.registry.Create(context.Background(), "laptop", key.Public(), clients.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if reg.ID != key.ClientID() {
		t.Fatalf("the server calls the client %s, the SDK %s", reg.ID, key.ClientID())
	}
	c, err := New(s.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTokenIsReusedAndRefreshed(t *testing.T) {
	s := newServer(t)
	c := newTestClient(t, s)
	ctx := context.Background()

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := c.accessToken(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(s.bodies) != 1 {
		t.Fatalf("10 callers caused %d token requests, want 1", len(s.bodies))
	}

	// The local clock moves, so the SDK asks for a new token a minute early.
	first, _ := c.accessToken(ctx)
	real := time.Now()
	c.expires = real.Add(refreshBefore - time.Second)
	second, err := c.accessToken(ctx)
	if err != nil || second == first || len(s.bodies) != 2 {
		t.Fatalf("the token was not refreshed (%d requests, err %v)", len(s.bodies), err)
	}

	seed := fmt.Sprintf("%x", c.key.private.Seed())
	for _, b := range s.bodies {
		if strings.Contains(b, seed) || strings.Contains(b, `"d"`) {
			t.Fatal("the private key was sent")
		}
	}
}

func TestUnknownClientGetsAnError(t *testing.T) {
	s := newServer(t)
	key, _ := GenerateKey()
	c, err := New(s.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.accessToken(context.Background())
	if e, ok := errors.AsType[*Error](err); !ok || e.Code != "invalid_client" || e.Status != http.StatusUnauthorized {
		t.Fatalf("err = %v, want invalid_client", err)
	}
}

func TestNewNeedsHTTPS(t *testing.T) {
	key, _ := GenerateKey()
	if _, err := New("http://api.example.com", key); err == nil {
		t.Fatal("plain http was accepted")
	}
}

func TestKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "a.key")
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadKey(path)
	if err != nil || !loaded.private.Equal(key.private) || loaded.ClientID() != key.ClientID() {
		t.Fatalf("LoadKey = %v, %v", loaded, err)
	}
	if err := key.Save(path); !errors.Is(err, os.ErrExist) {
		t.Errorf("Save over an existing file: %v, want ErrExist", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if s := fmt.Sprintf(format, key); s != "valet.Key("+key.ClientID()+")" {
			t.Errorf("printing a key with %s gives %q", format, s)
		}
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(path); err == nil || !strings.Contains(err.Error(), "other users") {
		t.Errorf("a readable key file: %v", err)
	}
	if _, err := LoadKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file was accepted")
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte(`{"kty":"OKP","crv":"Ed25519","d":"TESTONLY"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(bad); err == nil || strings.Contains(err.Error(), "TESTONLY") {
		t.Errorf("a broken key file: %v", err)
	}
}
