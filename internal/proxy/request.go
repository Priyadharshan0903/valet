package proxy

import (
	"encoding/base64"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

const (
	encodingUTF8   = "utf8"
	encodingBase64 = "base64"
)

var methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// outbound is a checked request that still holds placeholders.
type outbound struct {
	placeholder.Request
	method string
	host   string
	path   string
	uses   []placeholder.Use
}

func (o *outbound) policyRequest() policy.Request {
	names := make([]string, 0, len(o.Headers))
	for k := range o.Headers {
		names = append(names, k)
	}
	return policy.Request{Method: o.method, Host: o.host, Path: o.path, HeaderNames: names, Uses: o.uses}
}

// parse reads the body of /v1/proxy and refuses anything ambiguous, so that
// Valet, Go's HTTP client and the destination all see the same request.
func parse(w http.ResponseWriter, r *http.Request) (*outbound, error) {
	var in struct {
		Method       string            `json:"method"`
		URL          string            `json:"url"`
		Headers      map[string]string `json:"headers"`
		Body         string            `json:"body"`
		BodyEncoding string            `json:"body_encoding"`
	}
	if err := httpjson.Decode(w, r, maxJSON, &in); err != nil {
		return nil, err
	}
	invalid := func(detail string) error {
		return problem.New(http.StatusBadRequest, "invalid_request", detail)
	}

	if !slices.Contains(methods, in.Method) {
		return nil, invalid("The method must be one of " + strings.Join(methods, ", ") + ".")
	}
	out := &outbound{method: in.Method}

	var err error
	switch in.BodyEncoding {
	case "", encodingUTF8:
		out.Body = []byte(in.Body)
	case encodingBase64:
		if out.Body, err = base64.StdEncoding.DecodeString(in.Body); err != nil {
			return nil, invalid("The body is not valid base64.")
		}
	default:
		return nil, invalid("body_encoding must be utf8 or base64.")
	}
	if len(out.Body) > MaxRequestBody {
		return nil, problem.New(http.StatusRequestEntityTooLarge, "request_too_large", "The request body must be at most 1 MB.")
	}

	// Placeholders come first: one in the host or in a header name also makes the
	// request malformed, and it deserves the clearer error.
	out.URL, out.Headers = in.URL, in.Headers
	if out.uses, err = placeholder.Find(out.Request); err != nil {
		return nil, problem.New(http.StatusForbidden, "placeholder_location_denied", capitalise(err.Error())+".")
	}
	if out.Headers, err = parseHeaders(in.Headers); err != nil {
		return nil, err
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, invalid("The URL must be absolute, such as https://api.github.com/user.")
	}
	if u.User != nil {
		return nil, invalid("The URL must not hold a user name or password.")
	}
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") { // F1
		return nil, notAllowed("Only https on port 443 is allowed.")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return nil, notAllowed("The host must be a name, not an IP address.")
	}
	out.host = u.Hostname()
	out.path = u.EscapedPath()
	if out.path == "" {
		out.path = "/"
	}
	return out, nil
}

func notAllowed(detail string) error {
	return problem.New(http.StatusForbidden, "destination_not_allowed", detail)
}

// parseHeaders drops the headers that Valet sets itself and refuses malformed
// or repeated ones.
func parseHeaders(in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for name, value := range in {
		if !validHeaderName(name) || strings.ContainsAny(value, "\r\n\x00") {
			return nil, problem.New(http.StatusBadRequest, "invalid_request", "A header name or value has a character that is not allowed.")
		}
		key := http.CanonicalHeaderKey(name)
		switch key {
		case "Content-Length", // set from the real body
			"Accept-Encoding": // R3: an answer must arrive uncompressed to be scanned
			continue
		}
		if _, twice := out[key]; twice {
			return nil, problem.New(http.StatusBadRequest, "invalid_request", "The header "+key+" is set twice.")
		}
		out[key] = value
	}
	return out, nil
}

// validHeaderName checks for an RFC 9110 token.
func validHeaderName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(c rune) bool {
		letterOrDigit := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		return !letterOrDigit && !strings.ContainsRune("!#$%&'*+-.^_`|~", c)
	})
}

// capitalise turns an error text into the start of a sentence.
func capitalise(s string) string { return strings.ToUpper(s[:1]) + s[1:] }
