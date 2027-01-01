package vault

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Locations a placeholder may appear in (P2).
const (
	InHeaders = "headers"
	InQuery   = "query"
	InBody    = "body"
)

// The dashboard checks the same patterns in web/src/lib/validate.ts. A host
// must end in a letters-only label, so an IP address never matches.
var (
	hostRE  = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	routeRE = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE) /[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
)

// Checked returns a copy of p with defaults filled in, or an error that says
// what is wrong. Only a checked policy may be stored.
func (p Policy) Checked() (Policy, error) {
	p = p.clone()
	if len(p.AllowedHosts) == 0 {
		return Policy{}, fmt.Errorf("at least one allowed host is required")
	}
	for _, h := range p.AllowedHosts {
		if len(h) > 253 || !hostRE.MatchString(h) {
			return Policy{}, fmt.Errorf("host %q must be an exact lowercase name such as api.github.com, with no wildcard, scheme, port, path or IP address", h)
		}
	}
	if len(p.AllowedIn) == 0 {
		p.AllowedIn = []string{InHeaders}
	}
	for _, in := range p.AllowedIn {
		if in != InHeaders && in != InQuery && in != InBody {
			return Policy{}, fmt.Errorf("allowed location %q must be headers, query or body", in)
		}
	}
	for _, routes := range [][]string{p.AllowedRoutes, p.ApprovalRoutes} {
		for _, r := range routes {
			if err := CheckRoute(r); err != nil {
				return Policy{}, err
			}
		}
	}
	return p, nil
}

// CheckRoute accepts routes such as "POST /repos/*/issues", where "*" stands
// for exactly one path segment.
func CheckRoute(route string) error {
	if !routeRE.MatchString(route) {
		return fmt.Errorf(`route %q must look like "GET /user/repos" or "POST /repos/*/issues"`, route)
	}
	_, path, _ := strings.Cut(route, " ")
	if !NormalPath(path) {
		return fmt.Errorf(`route %q must not have a ".." segment, a "//" or an encoded slash, dot or control character`, route)
	}
	if slices.ContainsFunc(strings.Split(path, "/"), func(s string) bool { return s != "*" && strings.Contains(s, "*") }) {
		return fmt.Errorf(`route %q: "*" must be a whole path segment`, route)
	}
	return nil
}

// NormalPath reports whether an escaped URL path means the same thing to Valet
// and to the destination. Dot segments, empty segments and encoded slashes,
// dots, backslashes and control characters could slip past a route rule (P5). So
// could the same ones encoded twice, and "..;", which Java servers read as "..".
func NormalPath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "//") || strings.Contains(path, `\`) {
		return false
	}
	lower := strings.ToLower(path)
	for _, enc := range []string{"%2f", "%5c", "%2e", "%252f", "%255c", "%252e", "%0", "%1", "%7f"} {
		if strings.Contains(lower, enc) {
			return false
		}
	}
	return !slices.ContainsFunc(strings.Split(strings.ReplaceAll(lower, "%3b", ";"), "/"), func(s string) bool {
		name, _, params := strings.Cut(s, ";")
		return name == "." || name == ".." || name == "" && params
	})
}
