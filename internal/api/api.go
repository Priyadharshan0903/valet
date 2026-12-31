// Package api holds the JSON of the client API (PLAN.md section 6.1), shared by
// the server and by its clients.
package api

import "github.com/Priyadharshan0903/valet/internal/problem"

const (
	EncodingUTF8   = "utf8"
	EncodingBase64 = "base64"
)

// CatalogEntry is one secret that the client may use. It never holds a value.
type CatalogEntry struct {
	Name          string   `json:"name"`
	Placeholder   string   `json:"placeholder"`
	AllowedHosts  []string `json:"allowed_hosts"`
	AllowedRoutes []string `json:"allowed_routes"`
	AllowedIn     []string `json:"allowed_in"`
	Example       string   `json:"example"`
}

// ProxyRequest is the body of POST /v1/proxy.
type ProxyRequest struct {
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         string            `json:"body,omitempty"`
	BodyEncoding string            `json:"body_encoding,omitempty"`
}

// ProxyResponse is the scrubbed answer of the destination. A header can repeat,
// so each one holds a list.
type ProxyResponse struct {
	Status       int                 `json:"status"`
	Headers      map[string][]string `json:"headers"`
	Body         string              `json:"body"`
	BodyEncoding string              `json:"body_encoding"`
	RequestID    string              `json:"request_id"`
}

// Problem is how every error comes back.
type Problem = problem.Problem

// TokenRequest is the body of POST /v1/token.
type TokenRequest struct {
	// ClientAssertion is a JWT signed with the client's private key.
	ClientAssertion string `json:"client_assertion"`
}

// TokenResponse holds a short-lived access token.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"` // seconds
}
