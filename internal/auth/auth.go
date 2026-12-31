// Package auth decides who is calling /v1.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

// Client is a verified caller.
type Client struct {
	ID    string
	Name  string
	Scope policy.Scope
}

// Authenticator verifies the caller of r. Its error is safe to show. Identity
// never comes from the request body (A2).
type Authenticator interface {
	Authenticate(r *http.Request) (Client, error)
}

// DevClient accepts one static token and may use every secret. Temporary: it
// works only in local dev, and phase 5b removes it.
type DevClient struct {
	tokenHash [sha256.Size]byte
}

func NewDevClient(token string) *DevClient {
	return &DevClient{tokenHash: sha256.Sum256([]byte(token))}
}

func (d *DevClient) Authenticate(r *http.Request) (Client, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	// Comparing hashes takes the same time for any token, of any length.
	hash := sha256.Sum256([]byte(token))
	if !ok || subtle.ConstantTimeCompare(hash[:], d.tokenHash[:]) != 1 {
		return Client{}, unauthorized()
	}
	return Client{ID: "dev", Name: "dev", Scope: policy.Scope{AllSecrets: true}}, nil
}

// DenyAll refuses everyone. It is used when no way to log in is set up.
type DenyAll struct{}

func (DenyAll) Authenticate(*http.Request) (Client, error) { return Client{}, unauthorized() }

func unauthorized() error {
	return withChallenge(problem.New(http.StatusUnauthorized, "invalid_token", "A valid access token is required."))
}
