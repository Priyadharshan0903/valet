// Package auth decides who is calling /v1.
package auth

import (
	"net/http"

	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

// Client is a verified caller.
type Client struct {
	ID        string
	Name      string
	Scope     policy.Scope
	RateLimit int // requests per minute
}

// Authenticator verifies the caller of r. Its error is safe to show. Identity
// never comes from the request body (A2).
type Authenticator interface {
	Authenticate(r *http.Request) (Client, error)
}

func unauthorized() error {
	return withChallenge(problem.New(http.StatusUnauthorized, "invalid_token", "A valid access token is required."))
}
