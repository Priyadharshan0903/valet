package valet

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/valettest"
)

// start runs the real server with one registered client.
func start(t *testing.T, destination http.HandlerFunc) (*valettest.Server, *Client) {
	t.Helper()
	srv := valettest.Start(t, destination)
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if reg := srv.Register(t, "laptop", key.Public()); reg.ID != key.ClientID() {
		t.Fatalf("the server calls the client %s, the SDK %s", reg.ID, key.ClientID())
	}
	c, err := New(srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

func nothing(http.ResponseWriter, *http.Request) {}

func count(srv *valettest.Server, path string) (n int) {
	for _, r := range srv.Requests() {
		if r.Path == path {
			n++
		}
	}
	return n
}

func TestCatalogAndProxy(t *testing.T) {
	srv, c := start(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+valettest.RealKey {
			t.Errorf("the destination got %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusTeapot)
	})
	ctx := context.Background()
	entries, err := c.Catalog(ctx)
	if err != nil || len(entries) != 1 || entries[0].Name != "GITHUB_TOKEN" {
		t.Fatalf("Catalog = %+v, %v", entries, err)
	}
	req := ProxyRequest{Method: "GET", URL: "https://example.com/user", Headers: map[string]string{"Authorization": "Bearer {{secret:GITHUB_TOKEN}}"}}
	resp, err := c.Proxy(ctx, req)
	if err != nil || resp.Status != http.StatusTeapot {
		t.Fatalf("Proxy = %+v, %v; want the answer of the destination", resp, err)
	}
	req.URL = "https://example.com/admin"
	_, err = c.Proxy(ctx, req)
	if e, ok := errors.AsType[*Error](err); !ok || e.Code != "route_not_allowed" || e.Status != http.StatusForbidden {
		t.Fatalf("err = %v, want route_not_allowed", err)
	}

	// Every request has a proof of its own, and nothing holds the private key.
	seed := base64.RawURLEncoding.EncodeToString(c.key.private.Seed())
	seen := map[string]bool{}
	for _, r := range srv.Requests() {
		proof := r.Header.Get("DPoP")
		if proof == "" || seen[proof] {
			t.Errorf("%s: the proof is missing or was used before", r.Path)
		}
		seen[proof] = true
		if strings.Contains(fmt.Sprint(r), seed) {
			t.Fatal("the private key was sent")
		}
	}
}

func TestTokenIsReusedAndRefreshed(t *testing.T) {
	srv, c := start(t, nothing)
	ctx := context.Background()
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := c.Catalog(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := count(srv, "/v1/token"); n != 1 {
		t.Fatalf("10 calls made %d token requests, want 1", n)
	}
	first := c.token
	c.expires = time.Now().Add(refreshBefore - time.Second)
	if _, err := c.Catalog(ctx); err != nil || c.token == first {
		t.Fatalf("the token was not replaced a minute before it expires (err %v)", err)
	}
}

// Valet can stop accepting a token before it expires.
func TestRefusedTokenIsReplacedOnce(t *testing.T) {
	srv, c := start(t, nothing)
	c.token, c.expires = "TESTONLY-stale", time.Now().Add(time.Hour)
	if _, err := c.Catalog(context.Background()); err != nil {
		t.Fatalf("no retry with a new token: %v", err)
	}
	if n := count(srv, "/v1/catalog"); n != 2 {
		t.Errorf("%d calls, want 2", n)
	}

	if _, err := srv.Clients.Revoke(context.Background(), c.key.ClientID()); err != nil {
		t.Fatal(err)
	}
	_, err := c.Catalog(context.Background())
	if e, ok := errors.AsType[*Error](err); !ok || e.Code != "invalid_client" {
		t.Errorf("err = %v, want invalid_client for a revoked client", err)
	}
	if n := count(srv, "/v1/catalog"); n != 3 {
		t.Errorf("%d calls, want 3: the SDK must not retry without a new token", n)
	}
}

func TestAnswerThatIsNotFromValet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "<html>gateway</html>")
	}))
	defer srv.Close()
	key, _ := GenerateKey()
	c, err := New(srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Catalog(context.Background())
	if _, refused := errors.AsType[*Error](err); err == nil || refused {
		t.Fatalf("err = %v, want a plain error", err)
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
