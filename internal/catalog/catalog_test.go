package catalog

import (
	"context"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/ratelimit"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

type nobody struct{}

func (nobody) Authenticate(*http.Request) (auth.Client, error) {
	return auth.Client{}, problem.New(http.StatusUnauthorized, "invalid_token", "")
}

func limits() *ratelimit.Limiter {
	now := time.Now() // stands still, so that no new minute begins during a test
	return ratelimit.New(table.New[ratelimit.Window](nil, ratelimit.Table), func() time.Time { return now })
}

func emptySecrets(t *testing.T) *vault.Secrets {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	return vault.NewSecrets(keys, vault.NewMemStore(), time.Now)
}

type scopeAuth struct{ scope policy.Scope }

func (a scopeAuth) Authenticate(*http.Request) (auth.Client, error) {
	return auth.Client{ID: "c1", Scope: a.scope, RateLimit: 1}, nil
}

func TestCatalogShowsOnlyTheClientsSecrets(t *testing.T) {
	secrets := emptySecrets(t)
	for name, p := range map[string]vault.Policy{
		"GITHUB_TOKEN": {AllowedHosts: []string{"api.github.com"}, AllowedRoutes: []string{"GET /user"}},
		"MAPS_KEY":     {AllowedHosts: []string{"maps.example.com"}, AllowedIn: []string{"query"}},
		"HIDDEN_KEY":   {AllowedHosts: []string{"api.example.com"}},
	} {
		p, err := p.Checked()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := secrets.Set(context.Background(), name, []byte("TESTONLY-value-0000"), &p, vault.AnyRevision); err != nil {
			t.Fatal(err)
		}
	}

	h := New(scopeAuth{policy.Scope{Secrets: []string{"GITHUB_TOKEN", "MAPS_KEY", "GONE_KEY"}}}, limits(), secrets, slog.New(slog.DiscardHandler))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/catalog", nil))

	var got []api.CatalogEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
	}
	want := []api.CatalogEntry{
		{
			Name: "GITHUB_TOKEN", Placeholder: "{{secret:GITHUB_TOKEN}}", Example: "Authorization: Bearer {{secret:GITHUB_TOKEN}}",
			AllowedHosts: []string{"api.github.com"}, AllowedRoutes: []string{"GET /user"}, AllowedIn: []string{"headers"},
		},
		{
			Name: "MAPS_KEY", Placeholder: "{{secret:MAPS_KEY}}", Example: "https://maps.example.com/?key={{secret:MAPS_KEY}}",
			AllowedHosts: []string{"maps.example.com"}, AllowedRoutes: []string{}, AllowedIn: []string{"query"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("catalog = %+v\nwant      %+v", got, want)
	}
	if body := rec.Body.String(); strings.Contains(body, "TESTONLY") || strings.Contains(body, "0000") {
		t.Fatalf("the catalog shows part of a value: %s", body)
	}
}

func TestCatalogIsRateLimited(t *testing.T) {
	h := New(scopeAuth{}, limits(), emptySecrets(t), slog.New(slog.DiscardHandler))
	for _, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/catalog", nil))
		if rec.Code != want {
			t.Errorf("status = %d, want %d", rec.Code, want)
		}
	}
}

func TestCatalogNeedsALogin(t *testing.T) {
	h := New(nobody{}, limits(), nil, slog.New(slog.DiscardHandler))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/catalog", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}
