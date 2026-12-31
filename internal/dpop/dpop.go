// Package dpop holds what both sides of a DPoP proof (RFC 9449) agree on: the
// SDK makes proofs and internal/auth checks them. It stays small, because it is
// linked into every program that uses the SDK.
package dpop

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	Header = "DPoP"
	Scheme = "DPoP" // as in "Authorization: DPoP <token>"
	Type   = "dpop+jwt"
)

// Claims say which request a proof is for.
type Claims struct {
	Method    string           `json:"htm"`
	URL       string           `json:"htu"` // without query and fragment
	ID        string           `json:"jti"`
	IssuedAt  *jwt.NumericDate `json:"iat"`
	TokenHash string           `json:"ath,omitempty"`
}

// HashToken is the "ath" claim for an access token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// NewProof signs a proof for one request. accessToken is empty when there is no
// token yet. A proof works once, so a retry needs a new one.
func NewProof(key ed25519.PrivateKey, method, url, accessToken string, now time.Time) (string, error) {
	c := Claims{Method: method, URL: url, ID: rand.Text(), IssuedAt: jwt.NewNumericDate(now)}
	if accessToken != "" {
		c.TokenHash = HashToken(accessToken)
	}
	return Sign(key, c)
}

// Sign signs any claims. Tests use it to make bad proofs.
func Sign(key ed25519.PrivateKey, c Claims) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(Type))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(c).Serialize()
}
