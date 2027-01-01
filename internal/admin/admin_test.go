package admin

import (
	"bytes"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const fakeValue = "ghp_TESTONLY000000000000000000000000000"

type harness struct {
	h    http.Handler
	logs *bytes.Buffer
	seen *bytes.Buffer // every response header and body
	log  *audit.Log
	api  *API
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	x := &harness{logs: new(bytes.Buffer), seen: new(bytes.Buffer), log: audit.New(nil, audit.Table, time.Now)}
	log := slog.New(slog.NewJSONHandler(x.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	x.api = New(log, vault.NewSecrets(keys, vault.NewMemStore(), time.Now),
		clients.NewRegistry(table.New[clients.Client](nil, clients.Table), time.Now), x.log)
	x.h = x.api.Handler(NoStepUp)
	return x
}

func (x *harness) do(method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	_ = rec.Header().Write(x.seen)
	x.seen.Write(rec.Body.Bytes())
	return rec
}

const createBody = `{"value":"` + fakeValue + `","policy":{"allowed_hosts":["api.github.com"]}}`

func TestSecretLifecycle(t *testing.T) {
	x := newHarness(t)

	rec := x.do("PUT", "/secrets/GITHUB_TOKEN", createBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	for _, want := range []string{
		`"version":1`, `"fingerprint":"0000"`, `"rotated_at":null`, `"last_used_at":null`,
		`"policy":{"allowed_hosts":["api.github.com"],"allowed_routes":[],"allowed_in":["headers"],"approval_routes":[]}`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("create response lacks %s: %s", want, rec.Body)
		}
	}

	rec = x.do("PUT", "/secrets/GITHUB_TOKEN", `{"value":"ghp_TESTONLY1234"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"version":2`) || !strings.Contains(rec.Body.String(), "api.github.com") {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}

	rec = x.do("PATCH", "/secrets/GITHUB_TOKEN/policy", `{"allowed_hosts":["uploads.github.com"],"allowed_routes":["GET /user"],"allowed_in":["headers"],"approval_routes":[]}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "uploads.github.com") {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}

	rec = x.do("GET", "/secrets", "")
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0]["name"] != "GITHUB_TOKEN" {
		t.Fatalf("list: %d %s (err %v)", rec.Code, rec.Body, err)
	}

	if rec = x.do("DELETE", "/secrets/GITHUB_TOKEN", ""); rec.Code != http.StatusNoContent || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec = x.do("GET", "/secrets", ""); strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("list after delete: %s", rec.Body)
	}
}

func TestChangesNameTheRevision(t *testing.T) {
	x := newHarness(t)
	const policy = `"allowed_hosts":["api.github.com"]`
	create := `{"value":"` + fakeValue + `","policy":{` + policy + `},"revision":0}`
	seen := 0
	for _, tt := range []struct {
		name, method, path, body string
		status                   int
		code                     string
	}{
		{"new", "PUT", "/secrets/A", create, 201, ""},
		{"new, but it exists", "PUT", "/secrets/A", create, 409, "secret_exists"},
		{"policy", "PATCH", "/secrets/A/policy", `{` + policy + `,"revision":SEEN}`, 200, ""},
		{"policy, from an old page", "PATCH", "/secrets/A/policy", `{` + policy + `,"revision":OLD}`, 409, "conflict"},
		{"rotate, from an old page", "PUT", "/secrets/A", `{"value":"` + fakeValue + `","revision":OLD}`, 409, "conflict"},
		{"rotate", "PUT", "/secrets/A", `{"value":"` + fakeValue + `","revision":SEEN}`, 200, ""},
		{"without a revision", "PATCH", "/secrets/A/policy", `{` + policy + `}`, 200, ""},
	} {
		rec := x.do(tt.method, tt.path, strings.NewReplacer("SEEN", strconv.Itoa(seen), "OLD", strconv.Itoa(seen-1)).Replace(tt.body))
		if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.code) {
			t.Errorf("%s: %d %s, want %d %s", tt.name, rec.Code, rec.Body, tt.status, tt.code)
		}
		if rec.Code < 300 {
			var meta struct {
				Revision int `json:"revision"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
				t.Fatal(err)
			}
			seen = meta.Revision
		}
	}
}

func TestErrors(t *testing.T) {
	x := newHarness(t)
	if rec := x.do("PUT", "/secrets/GITHUB_TOKEN", createBody); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body)
	}
	tests := []struct {
		name, method, path, body string
		wantStatus               int
		wantCode                 string
	}{
		{"bad name", "PUT", "/secrets/github-token", createBody, 400, "invalid_name"},
		{"reserved name", "PUT", "/secrets/VALET_SIGNING_KEY", createBody, 400, "reserved_name"},
		{"reserved name, delete", "DELETE", "/secrets/VALET_SIGNING_KEY", "", 400, "reserved_name"},
		{"no policy", "PUT", "/secrets/NEW", `{"value":"` + fakeValue + `"}`, 400, "invalid_policy"},
		{"no host", "PUT", "/secrets/NEW", `{"value":"` + fakeValue + `","policy":{"allowed_hosts":[]}}`, 400, "invalid_policy"},
		{"wildcard host", "PATCH", "/secrets/GITHUB_TOKEN/policy", `{"allowed_hosts":["*.github.com"]}`, 400, "invalid_policy"},
		{"empty value", "PUT", "/secrets/NEW", `{"value":"","policy":{"allowed_hosts":["api.github.com"]}}`, 400, "invalid_value"},
		{"value of the wrong type", "PUT", "/secrets/NEW", `{"value":["` + fakeValue + `"]}`, 400, "invalid_body"},
		{"unknown field", "PUT", "/secrets/NEW", `{"value":"` + fakeValue + `","polcy":{}}`, 400, "invalid_body"},
		{"value as a field name", "PUT", "/secrets/NEW", `{"` + fakeValue + `":1}`, 400, "invalid_body"},
		{"large value", "PUT", "/secrets/NEW", `{"value":"` + strings.Repeat("a", vault.MaxValueSize+1) + `","policy":{"allowed_hosts":["api.github.com"]}}`, 413, "value_too_large"},
		{"large body", "PUT", "/secrets/NEW", `{"value":"` + strings.Repeat("a", maxBody) + `"}`, 413, "body_too_large"},
		{"missing secret, policy", "PATCH", "/secrets/NEW/policy", `{"allowed_hosts":["api.github.com"]}`, 404, "secret_not_found"},
		{"missing secret, delete", "DELETE", "/secrets/NEW", "", 404, "secret_not_found"},
		{"no way to read one secret", "GET", "/secrets/GITHUB_TOKEN", "", 404, "not_found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := x.do(tt.method, tt.path, tt.body)
			if rec.Code != tt.wantStatus || !strings.Contains(rec.Body.String(), `"code":"`+tt.wantCode+`"`) {
				t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, tt.wantStatus, tt.wantCode)
			}
		})
	}

	// S1: none of the calls above, good or bad, gave the value back.
	x.do("GET", "/secrets", "")
	for what, buf := range map[string]*bytes.Buffer{"responses": x.seen, "logs": x.logs} {
		if strings.Contains(buf.String(), fakeValue) {
			t.Errorf("the secret value appears in the %s", what)
		}
	}
}

func TestLocalOnly(t *testing.T) {
	h := LocalOnly(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	tests := []struct {
		name, host, origin string
		want               int
	}{
		{"valetctl", "127.0.0.1:8787", "", 204},
		{"IPv6", "[::1]:8787", "", 204},
		{"localhost", "localhost:8787", "", 204},
		{"web page", "127.0.0.1:8787", "https://evil.example", 403},
		{"local web page", "127.0.0.1:8787", "http://127.0.0.1:8787", 403},
		{"sandboxed page", "127.0.0.1:8787", "null", 403},
		{"DNS rebinding", "evil.example:8787", "", 403},
		{"look-alike host", "127.0.0.1.evil.example:8787", "", 403},
		{"no host", "", "", 403},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.Host = tt.host
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func noPasskey(*http.Request) error {
	return problem.New(http.StatusForbidden, "passkey_required", "")
}

// Every route that changes something asks for a passkey first, except revoking
// and narrowing a scope.
func TestWhichRoutesNeedAPasskey(t *testing.T) {
	h := New(slog.New(slog.DiscardHandler), nil, nil, nil).Handler(noPasskey) // would crash if a handler ran
	for _, route := range []string{"PUT /secrets/A", "PATCH /secrets/A/policy", "DELETE /secrets/A", "POST /clients"} {
		method, path, _ := strings.Cut(route, " ")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(createBody)))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "passkey_required") {
			t.Errorf("%s: %d %s, want 403 passkey_required", route, rec.Code, rec.Body)
		}
	}

	x := newHarness(t)
	if rec := x.do("POST", "/clients", clientBody); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body)
	}
	x.h = x.api.Handler(noPasskey)
	for _, tt := range []struct {
		name, body string
		want       int
	}{
		{"narrowing", `{"secrets":["GITHUB_TOKEN"],"routes":["GET /user"],"rate_limit_per_min":10}`, http.StatusOK},
		{"clearing the routes", `{"secrets":["GITHUB_TOKEN"],"routes":[],"rate_limit_per_min":10}`, http.StatusForbidden},
		{"another secret", `{"secrets":["GITHUB_TOKEN","OTHER"],"routes":["GET /user"],"rate_limit_per_min":10}`, http.StatusForbidden},
	} {
		if rec := x.do("PATCH", "/clients/"+clientID+"/scope", tt.body); rec.Code != tt.want {
			t.Errorf("%s: %d %s, want %d", tt.name, rec.Code, rec.Body, tt.want)
		}
	}
	if rec := x.do("POST", "/clients/"+clientID+"/revoke", ""); rec.Code != http.StatusOK {
		t.Errorf("revoke: %d, want it to work without a passkey", rec.Code)
	}
}
