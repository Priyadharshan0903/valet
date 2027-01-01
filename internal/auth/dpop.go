package auth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Priyadharshan0903/valet/internal/dpop"
	"github.com/Priyadharshan0903/valet/internal/jwk"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

const (
	proofLifetime = time.Minute // A4
	maxProofSize  = 4 << 10
)

// verifyProof checks that the sender of r holds the private key with the given
// thumbprint, right now and for this exact request (A4). accessToken is empty for
// POST /v1/token.
func (t *Tokens) verifyProof(ctx context.Context, r *http.Request, jkt, accessToken string) error {
	refuse := func(reason string) error {
		t.log.Info("DPoP proof refused", "reason", reason)
		return withChallenge(problem.New(http.StatusUnauthorized, "invalid_dpop_proof", "A valid DPoP proof is required."))
	}

	headers := r.Header.Values(dpop.Header)
	if len(headers) != 1 || len(headers[0]) > maxProofSize {
		return refuse("there must be exactly one proof")
	}
	tok, err := jwt.ParseSigned(headers[0], algorithms)
	if err != nil || len(tok.Headers) != 1 {
		return refuse("not a JWT signed with EdDSA")
	}
	head := tok.Headers[0]
	if head.ExtraHeaders[jose.HeaderType] != dpop.Type {
		return refuse("wrong typ")
	}
	if head.JSONWebKey == nil {
		return refuse("no jwk")
	}
	// The parser already refuses a private key here. The type check also makes
	// sure that nothing but a public Ed25519 key gets through.
	key, ok := head.JSONWebKey.Key.(ed25519.PublicKey)
	if !ok {
		return refuse("the jwk is not a public Ed25519 key")
	}
	if jwk.Thumbprint(key) != jkt {
		return refuse("signed by another key")
	}
	var claims dpop.Claims
	if err := tok.Claims(key, &claims); err != nil {
		return refuse("wrong signature")
	}

	now := t.now()
	want := ""
	if accessToken != "" {
		want = dpop.HashToken(accessToken)
	}
	switch {
	case claims.Method != r.Method:
		return refuse("htm is another method")
	case !t.sameURL(claims.URL, r.URL.Path):
		return refuse("htu is another URL")
	case claims.IssuedAt == nil || claims.IssuedAt.Time().Sub(now).Abs() > proofLifetime:
		return refuse("iat is missing, too old or in the future")
	case claims.TokenHash != want:
		return refuse("ath is for another token")
	case claims.ID == "" || len(claims.ID) > 128:
		return refuse("no usable jti")
	}

	// Last, so that a bad proof cannot use up an ID. If the table fails, the
	// request is refused.
	err = UseOnce(ctx, t.replays, "dpop|"+jkt+"|"+claims.ID, now)
	if errors.Is(err, ErrReplay) {
		return refuse("replayed")
	}
	return err
}

// sameURL compares htu with the public URL plus the path. It ignores the query
// and the fragment, as RFC 9449 says, and never looks at the Host header.
func (t *Tokens) sameURL(htu, path string) bool {
	u, err := url.Parse(htu)
	if err != nil || u.User != nil || u.Opaque != "" {
		return false
	}
	return strings.EqualFold(u.Scheme, t.publicURL.Scheme) && strings.EqualFold(u.Host, t.publicURL.Host) && u.Path == path
}

// withChallenge adds the header that RFC 9449 asks for on a 401.
func withChallenge(p *problem.Problem) *problem.Problem {
	p.Header = http.Header{"Www-Authenticate": {`DPoP error="` + p.Code + `", algs="EdDSA"`}}
	return p
}
