package policy

import (
	"errors"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

var secrets = map[string]vault.Policy{
	"GITHUB_TOKEN": {
		AllowedHosts:   []string{"api.github.com", "uploads.github.com"},
		AllowedRoutes:  []string{"GET /user/repos", "POST /repos/*/issues", "DELETE /repos/*"},
		AllowedIn:      []string{"headers"},
		ApprovalRoutes: []string{"DELETE /repos/*"},
	},
	"OPEN_KEY":   {AllowedHosts: []string{"api.github.com"}, AllowedIn: []string{"headers", "query"}},
	"STRIPE_KEY": {AllowedHosts: []string{"api.stripe.com"}, AllowedIn: []string{"headers", "body"}},
	"HIDDEN_KEY": {AllowedHosts: []string{"api.github.com"}, AllowedIn: []string{"headers"}},
	"NO_PLACE":   {AllowedHosts: []string{"api.github.com"}},
}

func lookup(name string) (vault.Policy, bool) {
	p, ok := secrets[name]
	return p, ok
}

var scope = Scope{Secrets: []string{"GITHUB_TOKEN", "OPEN_KEY", "STRIPE_KEY", "NO_PLACE", "DELETED_KEY"}}

func use(secret, in string) []placeholder.Use { return []placeholder.Use{{Secret: secret, In: in}} }

func codeOf(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	p, ok := errors.AsType[*problem.Problem](err)
	if !ok {
		t.Fatalf("err = %v is not a Problem", err)
	}
	return p.Code
}

func TestCheck(t *testing.T) {
	inHeader := use("GITHUB_TOKEN", "headers")
	open := use("OPEN_KEY", "headers")
	tests := []struct {
		name string
		req  Request
		want string // problem code, "" for allowed
	}{
		{"allowed", Request{Method: "GET", Host: "api.github.com", Path: "/user/repos", Uses: inHeader}, ""},
		{"wildcard segment", Request{Method: "POST", Host: "api.github.com", Path: "/repos/app/issues", Uses: inHeader}, ""},

		// P2
		{"location not allowed", Request{Method: "GET", Host: "api.github.com", Path: "/user/repos", Uses: use("GITHUB_TOKEN", "body")}, "placeholder_location_denied"},
		{"opted-in location", Request{Method: "GET", Host: "api.github.com", Path: "/x", Uses: use("OPEN_KEY", "query")}, ""},
		{"no location allowed at all", Request{Method: "GET", Host: "api.github.com", Path: "/x", Uses: use("NO_PLACE", "headers")}, "placeholder_location_denied"},

		// P3
		{"outside the scope", Request{Method: "GET", Host: "api.github.com", Path: "/x", Uses: use("HIDDEN_KEY", "headers")}, "secret_not_permitted"},
		{"unknown", Request{Method: "GET", Host: "api.github.com", Path: "/x", Uses: use("UNKNOWN_KEY", "headers")}, "secret_not_permitted"},
		{"in the scope but deleted", Request{Method: "GET", Host: "api.github.com", Path: "/x", Uses: use("DELETED_KEY", "headers")}, "secret_not_permitted"},

		// P4
		{"second host", Request{Method: "GET", Host: "uploads.github.com", Path: "/user/repos", Uses: inHeader}, ""},
		{"host in upper case", Request{Method: "GET", Host: "API.GitHub.com", Path: "/user/repos", Uses: inHeader}, ""},
		{"wrong host", Request{Method: "GET", Host: "evil.example", Path: "/user/repos", Uses: inHeader}, "host_not_allowed"},
		{"subdomain", Request{Method: "GET", Host: "x.api.github.com", Path: "/user/repos", Uses: inHeader}, "host_not_allowed"},
		{"host as a prefix", Request{Method: "GET", Host: "api.github.com.evil.example", Path: "/user/repos", Uses: inHeader}, "host_not_allowed"},
		{"trailing dot", Request{Method: "GET", Host: "api.github.com.", Path: "/user/repos", Uses: inHeader}, "host_not_allowed"},

		// P5, route list
		{"route not listed", Request{Method: "GET", Host: "api.github.com", Path: "/user", Uses: inHeader}, "route_not_allowed"},
		{"wrong method", Request{Method: "PUT", Host: "api.github.com", Path: "/user/repos", Uses: inHeader}, "route_not_allowed"},
		{"path is case-sensitive", Request{Method: "GET", Host: "api.github.com", Path: "/User/repos", Uses: inHeader}, "route_not_allowed"},
		{"wildcard is one segment only", Request{Method: "POST", Host: "api.github.com", Path: "/repos/me/app/issues", Uses: inHeader}, "route_not_allowed"},
		{"wildcard needs a segment", Request{Method: "DELETE", Host: "api.github.com", Path: "/repos/", Uses: inHeader}, "route_not_allowed"},
		{"trailing slash", Request{Method: "GET", Host: "api.github.com", Path: "/user/repos/", Uses: inHeader}, "route_not_allowed"},

		// P5, an empty route list allows every normal path
		{"no route list", Request{Method: "DELETE", Host: "api.github.com", Path: "/anything/at/all", Uses: open}, ""},
		{"root path", Request{Method: "GET", Host: "api.github.com", Path: "/", Uses: open}, ""},
		{"dots inside a segment", Request{Method: "GET", Host: "api.github.com", Path: "/compare/main...dev", Uses: open}, ""},
		{"dot segment", Request{Method: "GET", Host: "api.github.com", Path: "/a/../b", Uses: open}, "route_not_allowed"},
		{"encoded dot segment", Request{Method: "GET", Host: "api.github.com", Path: "/a/%2e%2E/b", Uses: open}, "route_not_allowed"},
		{"double slash", Request{Method: "GET", Host: "api.github.com", Path: "/a//b", Uses: open}, "route_not_allowed"},
		{"encoded slash", Request{Method: "GET", Host: "api.github.com", Path: "/a%2fb", Uses: open}, "route_not_allowed"},
		{"encoded twice", Request{Method: "GET", Host: "api.github.com", Path: "/a/..%252Fb", Uses: open}, "route_not_allowed"},
		{"dot segment with a parameter", Request{Method: "GET", Host: "api.github.com", Path: "/a/..;/b", Uses: open}, "route_not_allowed"},
		{"the same, encoded", Request{Method: "GET", Host: "api.github.com", Path: "/a/..%3Bx=1/b", Uses: open}, "route_not_allowed"},
		{"only a parameter", Request{Method: "GET", Host: "api.github.com", Path: "/a/;x/b", Uses: open}, "route_not_allowed"},
		{"NUL", Request{Method: "GET", Host: "api.github.com", Path: "/a%00", Uses: open}, "route_not_allowed"},
		{"ordinary parameter", Request{Method: "GET", Host: "api.github.com", Path: "/a;v=1/b%20c/100%25", Uses: open}, ""},
		{"a parameter does not fit an allowed route", Request{Method: "GET", Host: "api.github.com", Path: "/user/repos;x", Uses: inHeader}, "route_not_allowed"},
		{"backslash", Request{Method: "GET", Host: "api.github.com", Path: `/a\b`, Uses: open}, "route_not_allowed"},
		{"empty path", Request{Method: "GET", Host: "api.github.com", Path: "", Uses: open}, "route_not_allowed"},

		// P6
		{"forbidden header", Request{Method: "GET", Host: "api.github.com", Path: "/x", HeaderNames: []string{"Accept", "X-Forwarded-Host"}, Uses: open}, "header_not_allowed"},

		// P7
		{"no placeholder", Request{Method: "GET", Host: "api.github.com", Path: "/x"}, "no_placeholder"},

		// Every secret must pass.
		{"two secrets, both fine", Request{Method: "GET", Host: "api.github.com", Path: "/user/repos", Uses: append(use("GITHUB_TOKEN", "headers"), open...)}, ""},
		{"two secrets, second has another host", Request{Method: "GET", Host: "api.github.com", Path: "/user/repos", Uses: append(use("GITHUB_TOKEN", "headers"), use("STRIPE_KEY", "headers")...)}, "host_not_allowed"},
		{"one secret, second location denied", Request{Method: "GET", Host: "api.github.com", Path: "/user/repos", Uses: append(use("GITHUB_TOKEN", "headers"), use("GITHUB_TOKEN", "query")...)}, "placeholder_location_denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Check(scope, lookup, tt.req)
			if got := codeOf(t, err); got != tt.want {
				t.Fatalf("code = %q, want %q (err %v)", got, tt.want, err)
			}
		})
	}
}

// P3: a client must not learn from the error whether a secret exists.
func TestUnknownAndForbiddenSecretsLookTheSame(t *testing.T) {
	errFor := func(known map[string]vault.Policy) string {
		_, err := Check(Scope{}, func(n string) (vault.Policy, bool) { p, ok := known[n]; return p, ok },
			Request{Method: "GET", Host: "api.github.com", Path: "/", Uses: use("SOME_KEY", "headers")})
		p, ok := errors.AsType[*problem.Problem](err)
		if !ok {
			t.Fatalf("err = %v", err)
		}
		return p.Error()
	}
	exists := errFor(map[string]vault.Policy{"SOME_KEY": secrets["OPEN_KEY"]})
	if missing := errFor(nil); exists != missing {
		t.Fatalf("errors differ: %q and %q", exists, missing)
	}
}

func TestClientRoutes(t *testing.T) {
	s := Scope{Secrets: []string{"OPEN_KEY"}, Routes: []string{"GET /user"}}
	for path, want := range map[string]string{"/user": "", "/other": "route_not_allowed"} {
		_, err := Check(s, lookup, Request{Method: "GET", Host: "api.github.com", Path: path, Uses: use("OPEN_KEY", "headers")})
		if got := codeOf(t, err); got != want {
			t.Errorf("%s: code = %q, want %q", path, got, want)
		}
	}
}

func TestEmptyScopeAllowsNothing(t *testing.T) {
	r := Request{Method: "GET", Host: "api.github.com", Path: "/", Uses: use("OPEN_KEY", "headers")}
	if _, err := Check(Scope{}, lookup, r); codeOf(t, err) != "secret_not_permitted" {
		t.Errorf("empty scope: err = %v", err)
	}
}

func TestCheckHeaders(t *testing.T) {
	denied := []string{
		"Host", "Connection", "Proxy-Authorization", "Proxy-Connection", "X-Forwarded-For", "x-forwarded-anything",
		"Forwarded", "Transfer-Encoding", "TE", "Te", "Upgrade",
		"X-HTTP-Method-Override", "X-Original-URL", "X_HTTP_Method_Override",
	}
	for _, h := range denied {
		if codeOf(t, CheckHeaders([]string{h})) != "header_not_allowed" {
			t.Errorf("%s was accepted", h)
		}
	}
	if err := CheckHeaders([]string{"Accept", "Authorization", "Content-Type", "User-Agent", "X-GitHub-Api-Version"}); err != nil {
		t.Errorf("ordinary headers were refused: %v", err)
	}
}

func TestNeedsApproval(t *testing.T) {
	p := vault.Policy{
		AllowedHosts: []string{"api.github.com"}, AllowedIn: []string{"headers"},
		ApprovalRoutes: []string{"DELETE /repos/*/*", "POST /admin/keys"},
	}
	tests := []struct {
		method, path string
		want         bool
	}{
		{"DELETE", "/repos/me/app", true},
		{"GET", "/repos/me/app", false},
		{"DELETE", "/repos/me", false},
		{"POST", "/admin/keys", true},
		// Spellings that many servers treat as the same route.
		{"POST", "/admin/keys/", true},
		{"POST", "/Admin/KEYS", true},
		{"POST", "/%61dmin/keys", true},
		{"DELETE", "/repos/me/app/", true},
		{"POST", "/admin/keys;x=1", true},
		{"POST", "/admin;x=1/keys", true},
		{"POST", "/admin/keys%3Bx=1", true},
		{"POST", "/admin/keys.json", true},
		{"POST", "/admin/keys%20", true},
		{"POST", "/admin/keys.", true},
		{"DELETE", "/repos/me/app;x=1", true},
		// Other routes.
		{"POST", "/admin/keyset", false},
		{"POST", "/admin/keys-old", false},
		{"POST", "/admin/key", false},
	}
	for _, tt := range tests {
		d, err := Check(Scope{Secrets: []string{"A"}}, func(string) (vault.Policy, bool) { return p, true },
			Request{Method: tt.method, Host: "api.github.com", Path: tt.path, Uses: use("A", "headers")})
		if err != nil || d.NeedsApproval != tt.want {
			t.Errorf("%s %s: NeedsApproval = %v, err = %v; want %v", tt.method, tt.path, d.NeedsApproval, err, tt.want)
		}
	}
}
