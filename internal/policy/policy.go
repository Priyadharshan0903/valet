// Package policy decides whether a client may use a secret for a request. It
// is pure: no HTTP, no storage. Every rule denies by default.
package policy

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// Scope is what one client may use, on top of each secret's own policy.
type Scope struct {
	Secrets []string
	Routes  []string // empty means no extra limit
}

// Allows reports whether a secret is in the scope.
func (s Scope) Allows(secret string) bool {
	return slices.Contains(s.Secrets, secret)
}

// Request is what the rules look at.
type Request struct {
	Method      string
	Host        string // hostname without a port
	Path        string // escaped, as it will be sent
	HeaderNames []string
	Uses        []placeholder.Use
}

// Lookup returns the policy of a secret, and false if there is no such secret.
type Lookup func(name string) (vault.Policy, bool)

// Decision is the answer for a request that is allowed.
type Decision struct {
	NeedsApproval bool
}

// Check applies P2 to P7. The error is always a *problem.Problem and never
// holds a secret value. If a request uses several secrets, all must pass.
func Check(scope Scope, lookup Lookup, r Request) (Decision, error) {
	if err := CheckHeaders(r.HeaderNames); err != nil {
		return Decision{}, err
	}
	if len(r.Uses) == 0 {
		return Decision{}, problem.New(http.StatusBadRequest, "no_placeholder",
			"The request has no {{secret:NAME}} placeholder. Send it to the destination directly.")
	}
	if !vault.NormalPath(r.Path) {
		return Decision{}, routeDenied()
	}
	if len(scope.Routes) > 0 && !matchAny(scope.Routes, r.Method, r.Path) {
		return Decision{}, routeDenied()
	}

	var d Decision
	for _, u := range r.Uses {
		p, known := vault.Policy{}, false
		if scope.Allows(u.Secret) {
			p, known = lookup(u.Secret)
		}
		if !known {
			// P3: an unknown secret and one outside the scope look the same, so a
			// client cannot find out which names exist.
			return Decision{}, problem.New(http.StatusForbidden, "secret_not_permitted",
				"This client may not use "+u.Secret+", or it does not exist.")
		}
		if err := checkSecret(p, u, r); err != nil {
			return Decision{}, err
		}
		if matchApproval(p.ApprovalRoutes, r.Method, r.Path) {
			d.NeedsApproval = true
		}
	}
	return d, nil
}

func checkSecret(p vault.Policy, u placeholder.Use, r Request) error {
	if !slices.Contains(p.AllowedIn, u.In) { // P2
		return problem.New(http.StatusForbidden, "placeholder_location_denied",
			u.Secret+" may not be used in the "+u.In+" of a request.")
	}
	if !slices.Contains(p.AllowedHosts, strings.ToLower(r.Host)) { // P4
		return problem.New(http.StatusForbidden, "host_not_allowed",
			u.Secret+" may not be sent to this host.")
	}
	if len(p.AllowedRoutes) > 0 && !matchAny(p.AllowedRoutes, r.Method, r.Path) { // P5
		return routeDenied()
	}
	return nil
}

func routeDenied() error {
	return problem.New(http.StatusForbidden, "route_not_allowed", "This method and path are not allowed.")
}

// matchAny reports whether method and path match one of routes. "*" matches
// exactly one segment. Matching is case-sensitive (P5).
func matchAny(routes []string, method, path string) bool {
	return slices.ContainsFunc(routes, func(route string) bool {
		m, pattern, _ := strings.Cut(route, " ")
		return m == method && matchPath(pattern, path, func(a, b string) bool { return a == b })
	})
}

// matchApproval is looser than matchAny on purpose. A missed allow rule only
// blocks a request, but a missed approval rule would let a risky one through.
// Many APIs ignore case, a trailing slash and what sameRoute allows, so those must
// not hide a route.
func matchApproval(routes []string, method, path string) bool {
	trim := func(p string) string { return "/" + strings.Trim(p, "/") }
	return slices.ContainsFunc(routes, func(route string) bool {
		m, pattern, _ := strings.Cut(route, " ")
		return strings.EqualFold(m, method) && matchPath(trim(pattern), trim(path), sameRoute)
	})
}

// sameRoute reports whether a server may read the segment got as want. Java servers
// drop ";x=1" from "keys;x=1", Rails takes "keys.json" for "keys", and Windows
// ignores spaces and dots at the end.
func sameRoute(want, got string) bool {
	if strings.EqualFold(want, got) {
		return true
	}
	n := len(want)
	return n > 0 && len(got) > n && strings.EqualFold(want, got[:n]) && strings.IndexByte(";. ", got[n]) >= 0
}

// matchPath compares decoded segments, so /%75ser and /user are the same.
// NormalPath has already refused encoded slashes and dots.
func matchPath(pattern, path string, equal func(a, b string) bool) bool {
	want, got := strings.Split(pattern, "/"), strings.Split(path, "/")
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if i > 0 && want[i] == "*" && got[i] != "" {
			continue
		}
		w, err1 := url.PathUnescape(want[i])
		g, err2 := url.PathUnescape(got[i])
		if err1 != nil || err2 != nil || !equal(w, g) {
			return false
		}
	}
	return true
}
