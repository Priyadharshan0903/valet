package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

func testServer(t *testing.T, cfg config.Config) http.Handler {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	cfg.PublicURL = &url.URL{Scheme: "http", Host: "127.0.0.1:8787"}
	s, err := New(Options{Config: cfg, Log: slog.New(slog.DiscardHandler), Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return s.Handler()
}

var localDev = config.Config{Env: config.EnvDev, Local: true}

func TestRoutes(t *testing.T) {
	h := testServer(t, localDev)

	tests := []struct {
		method, path string
		wantStatus   int
		wantBody     string
	}{
		{http.MethodGet, "/healthz", http.StatusOK, `{"status":"ok"}`},
		{http.MethodHead, "/healthz", http.StatusOK, ""},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed, ""},
		{http.MethodGet, "/nope", http.StatusNotFound, ""},
		{http.MethodGet, "/v1/catalog", http.StatusUnauthorized, ""},
		{http.MethodPost, "/v1/proxy", http.StatusUnauthorized, ""},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantBody != "" {
				if got := strings.TrimSpace(rec.Body.String()); got != tt.wantBody {
					t.Fatalf("body = %q, want %q", got, tt.wantBody)
				}
				if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
					t.Fatalf("Content-Type = %q", ct)
				}
			}
		})
	}
}

func TestAdminIsNeverOpen(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.Config
		want int
	}{
		{"local dev", config.Config{Env: config.EnvDev, Local: true}, http.StatusOK},
		{"Lambda without an IAM identity", config.Config{Env: config.EnvProd}, http.StatusForbidden},
		{"dev on Lambda", config.Config{Env: config.EnvDev}, http.StatusForbidden},
		{"prod on a plain server", config.Config{Env: config.EnvProd, Local: true}, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/cli/admin/secrets", nil)
			r.Host = "127.0.0.1:8787"
			rec := httptest.NewRecorder()
			testServer(t, tt.cfg).ServeHTTP(rec, r)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestDashboardRoutes(t *testing.T) {
	cfg := localDev
	if rec := get(testServer(t, cfg), "/admin/session"); rec.Code != http.StatusNotFound {
		t.Errorf("without a dashboard, /admin answers %d", rec.Code)
	}
	cfg.Login = &config.Login{
		Domain:    "localhost",
		Dashboard: &url.URL{Scheme: "http", Host: "localhost:5173"}, Callback: &url.URL{Scheme: "http", Host: "localhost:8787", Path: "/auth/github/callback"},
		GitHubClientID: "client-1", GitHubOwnerID: 1,
	}
	h := testServer(t, cfg)
	for path, want := range map[string]int{
		"/admin/session": http.StatusUnauthorized, "/admin/secrets": http.StatusUnauthorized, "/admin/nope": http.StatusUnauthorized,
		"/auth/github/login": http.StatusFound, "/auth/nope": http.StatusNotFound,
	} {
		if rec := get(h, path); rec.Code != want {
			t.Errorf("%s: status %d, want %d", path, rec.Code, want)
		}
	}
	if to := get(h, "/auth/github/login").Header().Get("Location"); !strings.HasPrefix(to, "https://github.com/login/oauth/authorize?client_id=client-1&") {
		t.Errorf("the login goes to %s", to)
	}
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}
