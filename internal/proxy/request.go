package proxy

import (
	"cmp"
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
)

const maxURL = 8 << 10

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

// secretNames lists each secret once.
func (o *outbound) secretNames() []string {
	names := make([]string, 0, len(o.uses))
	for _, u := range o.uses {
		names = append(names, u.Secret)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// parse reads the body of /v1/proxy and refuses anything ambiguous, so that
// Valet, Go's HTTP client and the destination all see the same request. With an
// error it still returns what it found out, for the audit log.
func parse(w http.ResponseWriter, r *http.Request) (*outbound, error) {
	out := &outbound{}
	var in api.ProxyRequest
	if err := httpjson.Decode(w, r, maxJSON, &in); err != nil {
		return out, err
	}
	invalid := func(detail string) error {
		return problem.New(http.StatusBadRequest, "invalid_request", detail)
	}
	if len(in.URL) > maxURL {
		return out, invalid("The URL must be at most 8 KB.")
	}
	u, urlErr := url.Parse(in.URL)
	if urlErr == nil {
		out.host, out.path = u.Hostname(), cmp.Or(u.EscapedPath(), "/")
	}
	if !slices.Contains(methods, in.Method) {
		return out, invalid("The method must be one of " + strings.Join(methods, ", ") + ".")
	}
	out.method = in.Method

	var err error
	switch in.BodyEncoding {
	case "", api.EncodingUTF8:
		out.Body = []byte(in.Body)
	case api.EncodingBase64:
		if out.Body, err = base64.StdEncoding.DecodeString(in.Body); err != nil {
			return out, invalid("The body is not valid base64.")
		}
	default:
		return out, invalid("body_encoding must be utf8 or base64.")
	}
	if len(out.Body) > MaxRequestBody {
		return out, problem.New(http.StatusRequestEntityTooLarge, "request_too_large", "The request body must be at most 1 MB.")
	}

	// Placeholders come first: one in the host or in a header name also makes the
	// request malformed, and it deserves the clearer error.
	out.URL, out.Headers = in.URL, in.Headers
	if out.uses, err = placeholder.Find(out.Request); err != nil {
		return out, problem.New(http.StatusForbidden, "placeholder_location_denied", capitalise(err.Error())+".")
	}
	if out.Headers, err = parseHeaders(in.Headers); err != nil {
		return out, err
	}
	if urlErr != nil || u.Host == "" || u.Opaque != "" {
		return out, invalid("The URL must be absolute, such as https://api.github.com/user.")
	}
	if u.User != nil {
		return out, invalid("The URL must not hold a user name or password.")
	}
	return out, ssrf.CheckURL(u)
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
