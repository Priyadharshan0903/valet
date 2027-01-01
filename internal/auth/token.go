package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/dpop"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const (
	tokenLifetime     = 10 * time.Minute
	assertionLifetime = time.Minute
	clockSkew         = 30 * time.Second // A1
	maxTokenBody      = 16 << 10
	accessTokenType   = "at+jwt"
)

// algorithms is pinned: "none", HMAC and RSA are refused while parsing (A1).
var algorithms = []jose.SignatureAlgorithm{jose.EdDSA}

// accessClaims are the claims of an access token (PLAN.md section 6.1).
type accessClaims struct {
	jwt.Claims
	TokenVersion int          `json:"tv"`
	Confirmation confirmation `json:"cnf"`
}

// confirmation binds a token to the client's key (RFC 7800).
type confirmation struct {
	JKT string `json:"jkt"`
}

// Tokens issues access tokens and verifies them.
type Tokens struct {
	publicURL *url.URL
	clients   *clients.Registry
	signing   *signingKey
	replays   *table.Table[JTI]
	denylist  *table.Table[JTI]
	log       *slog.Logger
	now       func() time.Time
}

// TokensConfig lists what Tokens needs. All fields are required.
type TokensConfig struct {
	PublicURL *url.URL // never taken from the Host header
	Keys      vault.KeyProvider
	Clients   *clients.Registry
	Admin     *table.Table[SealedKey]
	Replays   *table.Table[JTI]
	Denylist  *table.Table[JTI]
	Log       *slog.Logger
	Now       func() time.Time
}

func NewTokens(c TokensConfig) *Tokens {
	return &Tokens{
		publicURL: c.PublicURL, clients: c.Clients, signing: &signingKey{keys: c.Keys, table: c.Admin},
		replays: c.Replays, denylist: c.Denylist, log: c.Log, now: c.Now,
	}
}

func (t *Tokens) tokenURL() string { return t.publicURL.String() + "/v1/token" }

// audience is the host of Valet, so a token for one deployment is useless at
// another.
func (t *Tokens) audience() string { return t.publicURL.Host }

// ServeHTTP is POST /v1/token: it swaps a signed assertion for an access token.
func (t *Tokens) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	resp, err := t.issue(w, r)
	if err == nil {
		err = httpjson.Write(w, http.StatusOK, resp)
	}
	if err != nil {
		problem.WriteError(w, t.log, err)
	}
}

func (t *Tokens) issue(w http.ResponseWriter, r *http.Request) (*api.TokenResponse, error) {
	var in api.TokenRequest
	if err := httpjson.Decode(w, r, maxTokenBody, &in); err != nil {
		return nil, err
	}
	c, err := t.verifyAssertion(r.Context(), in.ClientAssertion)
	if err != nil {
		return nil, err
	}
	if err := t.verifyProof(r.Context(), r, c.JKT, ""); err != nil {
		return nil, err
	}
	token, err := t.sign(r.Context(), c)
	if err != nil {
		return nil, err
	}
	return &api.TokenResponse{AccessToken: token, TokenType: dpop.Scheme, ExpiresIn: int(tokenLifetime.Seconds())}, nil
}

func (t *Tokens) sign(ctx context.Context, c clients.Client) (string, error) {
	key, err := t.signing.get(ctx)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithType(accessTokenType))
	if err != nil {
		return "", err
	}
	now := t.now()
	return jwt.Signed(signer).Claims(accessClaims{
		Claims: jwt.Claims{
			Subject: c.ID, Audience: jwt.Audience{t.audience()}, ID: rand.Text(),
			IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(tokenLifetime)),
		},
		TokenVersion: c.TokenVersion, Confirmation: confirmation{JKT: c.JKT},
	}).Serialize()
}

// verifyAssertion checks a JWT that the client signed with its own key (RFC
// 7523). Every failure gives the same answer, so a caller cannot find out which
// client IDs exist.
func (t *Tokens) verifyAssertion(ctx context.Context, raw string) (clients.Client, error) {
	refuse := func(reason string) (clients.Client, error) {
		t.log.Info("client assertion refused", "reason", reason)
		return clients.Client{}, problem.New(http.StatusUnauthorized, "invalid_client", "The client assertion is not valid.")
	}
	tok, err := jwt.ParseSigned(raw, algorithms)
	if err != nil {
		return refuse("not a JWT signed with EdDSA")
	}
	// The ID is needed to find the key that checks the signature. Nothing else is
	// trusted until then.
	var hint jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&hint); err != nil || hint.Subject == "" || len(hint.Subject) > 128 {
		return refuse("no usable subject")
	}
	c, err := t.clients.Get(ctx, hint.Subject)
	if errors.Is(err, clients.ErrNotFound) {
		return refuse("unknown client")
	}
	if err != nil {
		return clients.Client{}, err
	}
	var claims jwt.Claims
	if err := tok.Claims(ed25519.PublicKey(c.PublicKey), &claims); err != nil {
		return refuse("wrong signature")
	}
	now := t.now()
	switch {
	case !c.Active():
		return refuse("the client is disabled")
	case claims.Issuer != c.ID || claims.Subject != c.ID:
		return refuse("iss and sub must both be the client ID")
	case !slices.Contains(claims.Audience, t.tokenURL()):
		return refuse("wrong audience")
	case claims.ID == "" || len(claims.ID) > 128:
		return refuse("no usable jti")
	case claims.Expiry == nil || claims.Expiry.Time().After(now.Add(assertionLifetime+clockSkew)):
		return refuse("exp is missing or too far away")
	}
	if err := checkTimes(claims, now); err != nil {
		return refuse(err.Error())
	}
	// A6. The client ID is part of the key, so one client cannot use up the IDs
	// of another.
	err = UseOnce(ctx, t.replays, "assertion|"+c.ID+"|"+claims.ID, now)
	if errors.Is(err, ErrReplay) {
		return refuse("replayed")
	}
	return c, err
}

// checkTimes refuses expired tokens and tokens from the future.
func checkTimes(c jwt.Claims, now time.Time) error {
	if c.Expiry == nil || !now.Before(c.Expiry.Time().Add(clockSkew)) {
		return errors.New("expired")
	}
	if c.IssuedAt != nil && c.IssuedAt.Time().After(now.Add(clockSkew)) {
		return errors.New("issued in the future")
	}
	if c.NotBefore != nil && c.NotBefore.Time().After(now.Add(clockSkew)) {
		return errors.New("not valid yet")
	}
	return nil
}

// verify checks an access token (A1 to A3) and returns the client it belongs to.
// The client is read again each time, so a revoked one is cut off at once.
func (t *Tokens) verify(ctx context.Context, raw string) (clients.Client, error) {
	refuse := func(reason string) (clients.Client, error) {
		t.log.Info("access token refused", "reason", reason)
		return clients.Client{}, unauthorized()
	}
	tok, err := jwt.ParseSigned(raw, algorithms)
	if err != nil || len(tok.Headers) != 1 || tok.Headers[0].ExtraHeaders[jose.HeaderType] != accessTokenType {
		return refuse("not an access token signed with EdDSA")
	}
	key, err := t.signing.get(ctx)
	if err != nil {
		return clients.Client{}, err
	}
	var claims accessClaims
	if err := tok.Claims(key.Public(), &claims); err != nil {
		return refuse("wrong signature")
	}
	if !slices.Contains(claims.Audience, t.audience()) {
		return refuse("wrong audience")
	}
	if claims.IssuedAt == nil {
		return refuse("no iat")
	}
	if err := checkTimes(claims.Claims, t.now()); err != nil {
		return refuse(err.Error())
	}

	c, err := t.clients.Get(ctx, claims.Subject)
	if errors.Is(err, clients.ErrNotFound) {
		return refuse("unknown client")
	}
	if err != nil {
		return clients.Client{}, err
	}
	if !c.Active() || claims.TokenVersion != c.TokenVersion || claims.Confirmation.JKT != c.JKT {
		return refuse("revoked")
	}
	_, err = t.denylist.Get(ctx, claims.ID)
	if err == nil {
		return refuse("on the denylist")
	}
	if !errors.Is(err, table.ErrNotFound) {
		return clients.Client{}, err // never fail open
	}
	return c, nil
}

// Authenticate accepts "Authorization: DPoP <token>" with a matching proof. A
// token alone is useless, so "Bearer" is refused.
func (t *Tokens) Authenticate(r *http.Request) (Client, error) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return Client{}, unauthorized()
	}
	scheme, raw, _ := strings.Cut(headers[0], " ")
	if !strings.EqualFold(scheme, dpop.Scheme) {
		return Client{}, unauthorized()
	}
	c, err := t.verify(r.Context(), raw)
	if err != nil {
		return Client{}, err
	}
	if err := t.verifyProof(r.Context(), r, c.JKT, raw); err != nil {
		return Client{}, err
	}
	if err := t.clients.Seen(r.Context(), c); err != nil {
		t.log.Warn("could not update last_seen_at", "client_id", c.ID, "error", err)
	}
	return Client{
		ID: c.ID, Name: c.Name, RateLimit: c.Scope.RateLimitPerMin,
		Scope: policy.Scope{Secrets: c.Scope.Secrets, Routes: c.Scope.Routes},
	}, nil
}
