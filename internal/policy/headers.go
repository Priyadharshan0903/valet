package policy

import (
	"net/http"
	"slices"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

// Headers a client may not set (P6). The first group belongs to the connection
// or decides where a request goes. The second makes some servers run another
// method or path than the one the route rules checked.
var (
	deniedHeaders = []string{
		"host", "connection", "forwarded", "transfer-encoding", "te", "upgrade",
		"x-http-method", "x-http-method-override", "x-method-override", "x-original-url", "x-rewrite-url",
	}
	deniedHeaderPrefixes = []string{"proxy-", "x-forwarded-"}
)

// CheckHeaders applies P6 to header names in any letter case. "_" counts as
// "-", because some servers cannot tell them apart.
func CheckHeaders(names []string) error {
	for _, n := range names {
		lower := strings.ReplaceAll(strings.ToLower(n), "_", "-")
		if slices.Contains(deniedHeaders, lower) ||
			slices.ContainsFunc(deniedHeaderPrefixes, func(p string) bool { return strings.HasPrefix(lower, p) }) {
			return problem.New(http.StatusForbidden, "header_not_allowed", "The request may not set the header "+lower+".")
		}
	}
	return nil
}
