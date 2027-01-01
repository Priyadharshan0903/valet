package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const publicURL = "https://api.example.com"

type tokenFixture struct {
	t      *testing.T
	cfg    TokensConfig
	tokens *Tokens
	now    time.Time
	key    ed25519.PrivateKey
	client clients.Client
}

func newTokenFixture(t *testing.T) *tokenFixture {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	f := &tokenFixture{t: t, now: time.Now().Truncate(time.Second)}
	clock := func() time.Time { return f.now }
	u, _ := url.Parse(publicURL)
	f.cfg = TokensConfig{
		PublicURL: u, Keys: keys, Clients: clients.NewRegistry(table.New[clients.Client](nil, clients.Table), clock),
		Admin: table.New[SealedKey](nil, AdminTable), Replays: table.New[JTI](nil, ReplayTable), Denylist: table.New[JTI](nil, DenylistTable),
		Log: slog.New(slog.DiscardHandler), Now: clock,
	}
	f.tokens = NewTokens(f.cfg)
	f.key, f.client = f.register("laptop")
	return f
}

func (f *tokenFixture) register(name string) (ed25519.PrivateKey, clients.Client) {
	f.t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	c, err := f.cfg.Clients.Create(context.Background(), name, pub, clients.Scope{Secrets: []string{"GITHUB_TOKEN"}, Routes: []string{"GET /user"}, RateLimitPerMin: 7})
	if err != nil {
		f.t.Fatal(err)
	}
	return priv, c
}

// claims are those of a good assertion. Tests change one thing at a time.
func (f *tokenFixture) claims() jwt.Claims {
	return jwt.Claims{
		Issuer: f.client.ID, Subject: f.client.ID, Audience: jwt.Audience{publicURL + "/v1/token"}, ID: rand.Text(),
		IssuedAt: jwt.NewNumericDate(f.now), Expiry: jwt.NewNumericDate(f.now.Add(time.Minute)),
	}
}

func signJWT(t *testing.T, alg jose.SignatureAlgorithm, key any, typ string, claims any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func unsignedJWT(claims any) string {
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt"}`)) + "." + enc.EncodeToString(b) + "."
}

// exchange calls POST /v1/token.
func (f *tokenFixture) exchange(assertion string) (*httptest.ResponseRecorder, api.TokenResponse) {
	f.t.Helper()
	body, _ := json.Marshal(api.TokenRequest{ClientAssertion: assertion})
	r := httptest.NewRequest("POST", "/v1/token", strings.NewReader(string(body)))
	r.Header.Set("DPoP", f.proof(f.key, "POST", "/v1/token", ""))
	rec := httptest.NewRecorder()
	f.tokens.ServeHTTP(rec, r)
	var out api.TokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func (f *tokenFixture) accessToken() string {
	f.t.Helper()
	rec, out := f.exchange(signJWT(f.t, jose.EdDSA, f.key, "JWT", f.claims()))
	if rec.Code != http.StatusOK || out.TokenType != "DPoP" || out.ExpiresIn != 600 {
		f.t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	return out.AccessToken
}

// A name that no client can have must not reach DynamoDB, which refuses long keys
// with an error of its own.
func TestLongSubjectIsNotLookedUp(t *testing.T) {
	f := newTokenFixture(t)
	f.cfg.Clients = clients.NewRegistry(table.New[clients.Client](dynamotest.Down(), clients.Table), f.cfg.Now)
	f.tokens = NewTokens(f.cfg)
	for length, status := range map[int]int{128: http.StatusInternalServerError, 129: http.StatusUnauthorized} {
		c := f.claims()
		c.Subject = strings.Repeat("a", length)
		if rec, _ := f.exchange(signJWT(t, jose.EdDSA, f.key, "JWT", c)); rec.Code != status {
			t.Errorf("%d characters: %d %s, want %d", length, rec.Code, rec.Body, status)
		}
	}
}

func TestTokenEndpointRefusesBadAssertions(t *testing.T) {
	f := newTokenFixture(t)
	otherKey, other := f.register("other")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	with := func(change func(*jwt.Claims)) string {
		c := f.claims()
		change(&c)
		return signJWT(t, jose.EdDSA, f.key, "JWT", c)
	}
	tests := map[string]string{
		"empty":     "",
		"long sub":  with(func(c *jwt.Claims) { c.Subject = strings.Repeat("a", 3000) }),
		"not a JWT": "abc",
		"alg none":  unsignedJWT(f.claims()),
		"alg RS256": signJWT(t, jose.RS256, rsaKey, "JWT", f.claims()),
		"alg HS256 with the public key as the secret": signJWT(t, jose.HS256, []byte(f.key.Public().(ed25519.PublicKey)), "JWT", f.claims()),
		"signed by another client":                    signJWT(t, jose.EdDSA, otherKey, "JWT", f.claims()),
		"unknown client":                              with(func(c *jwt.Claims) { c.Issuer, c.Subject = "cli_unknown", "cli_unknown" }),
		"iss is not the client":                       with(func(c *jwt.Claims) { c.Issuer = other.ID }),
		"no iss":                                      with(func(c *jwt.Claims) { c.Issuer = "" }),
		"wrong aud":                                   with(func(c *jwt.Claims) { c.Audience = jwt.Audience{"https://evil.example/v1/token"} }),
		"no aud":                                      with(func(c *jwt.Claims) { c.Audience = nil }),
		"no jti":                                      with(func(c *jwt.Claims) { c.ID = "" }),
		"no exp":                                      with(func(c *jwt.Claims) { c.Expiry = nil }),
		"exp too far away":                            with(func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(f.now.Add(2 * time.Minute)) }),
		"expired":                                     with(func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(f.now.Add(-time.Minute)) }),
		"future iat":                                  with(func(c *jwt.Claims) { c.IssuedAt = jwt.NewNumericDate(f.now.Add(time.Minute)) }),
	}
	var body string
	for name, assertion := range tests {
		rec, _ := f.exchange(assertion)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, rec.Code)
		}
		if body == "" {
			body = rec.Body.String()
		}
		if rec.Body.String() != body {
			t.Errorf("%s: the answer differs, so a caller can tell the cases apart: %s", name, rec.Body)
		}
	}
}

// A6: an assertion works once, also when it is sent many times at once.
func TestAssertionIsSingleUse(t *testing.T) {
	f := newTokenFixture(t)
	assertion := signJWT(t, jose.EdDSA, f.key, "JWT", f.claims())
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if rec, _ := f.exchange(assertion); rec.Code == http.StatusOK {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if n := ok.Load(); n != 1 {
		t.Fatalf("the same assertion worked %d times", n)
	}
}

func (f *tokenFixture) authenticate(token string) (Client, error) {
	r := httptest.NewRequest("GET", "/v1/catalog", nil)
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", f.proof(f.key, "GET", "/v1/catalog", token))
	return f.tokens.Authenticate(r)
}

func TestAccessTokenCarriesTheClientsScope(t *testing.T) {
	f := newTokenFixture(t)
	c, err := f.authenticate(f.accessToken())
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != f.client.ID || !c.Scope.Allows("GITHUB_TOKEN") || c.Scope.Allows("OTHER") || len(c.Scope.Routes) != 1 || c.RateLimit != 7 {
		t.Fatalf("client = %+v", c)
	}
	if got, _ := f.cfg.Clients.Get(context.Background(), f.client.ID); got.LastSeenAt.IsZero() {
		t.Error("last_seen_at was not updated")
	}
}

func TestAccessTokenVerification(t *testing.T) {
	f := newTokenFixture(t)
	server, err := f.tokens.signing.get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	good := func() accessClaims {
		return accessClaims{
			Claims: jwt.Claims{
				Subject: f.client.ID, Audience: jwt.Audience{"api.example.com"}, ID: rand.Text(),
				IssuedAt: jwt.NewNumericDate(f.now), Expiry: jwt.NewNumericDate(f.now.Add(time.Minute)),
			},
			TokenVersion: 1, Confirmation: confirmation{JKT: f.client.JKT},
		}
	}
	with := func(change func(*accessClaims)) string {
		c := good()
		change(&c)
		return signJWT(t, jose.EdDSA, server, accessTokenType, c)
	}
	if _, err := f.authenticate(with(func(*accessClaims) {})); err != nil {
		t.Fatalf("a good token was refused: %v", err)
	}
	if _, err := f.authenticate(with(func(c *accessClaims) { c.Expiry = jwt.NewNumericDate(f.now.Add(-20 * time.Second)) })); err != nil {
		t.Errorf("a token within the clock skew was refused: %v", err)
	}
	deniedID := "TESTONLY-denied"
	if err := f.cfg.Denylist.Put(context.Background(), JTI{ID: deniedID, ExpiresAt: f.now.Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	tests := map[string]string{
		"alg none":                  unsignedJWT(good()),
		"signed by the client":      signJWT(t, jose.EdDSA, f.key, accessTokenType, good()),
		"HS256 with the public key": signJWT(t, jose.HS256, []byte(server.Public().(ed25519.PublicKey)), accessTokenType, good()),
		"another token type":        signJWT(t, jose.EdDSA, server, "JWT", good()),
		"wrong aud":                 with(func(c *accessClaims) { c.Audience = jwt.Audience{"other.example.com"} }),
		"expired":                   with(func(c *accessClaims) { c.Expiry = jwt.NewNumericDate(f.now.Add(-time.Minute)) }),
		"no exp":                    with(func(c *accessClaims) { c.Expiry = nil }),
		"no iat":                    with(func(c *accessClaims) { c.IssuedAt = nil }),
		"future iat":                with(func(c *accessClaims) { c.IssuedAt = jwt.NewNumericDate(f.now.Add(time.Minute)) }),
		"unknown client":            with(func(c *accessClaims) { c.Subject = "cli_unknown" }),
		"old token version":         with(func(c *accessClaims) { c.TokenVersion = 0 }),
		"another key":               with(func(c *accessClaims) { c.Confirmation.JKT = "x" }),
		"on the denylist":           with(func(c *accessClaims) { c.ID = deniedID }),
		"empty":                     "",
	}
	for name, token := range tests {
		if _, err := f.authenticate(token); err == nil {
			t.Errorf("%s: the token was accepted", name)
		}
	}
}

// Revoking a client stops a live token on the very next request (A3).
func TestRevokedClientIsCutOffAtOnce(t *testing.T) {
	f := newTokenFixture(t)
	token := f.accessToken()
	if _, err := f.authenticate(token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cfg.Clients.Revoke(context.Background(), f.client.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.authenticate(token); err == nil {
		t.Error("the live token still works")
	}
	if rec, _ := f.exchange(signJWT(t, jose.EdDSA, f.key, "JWT", f.claims())); rec.Code != http.StatusUnauthorized {
		t.Error("the revoked client got a new token")
	}
}

// If Valet cannot read the denylist, nobody gets in.
func TestDenylistFailsClosed(t *testing.T) {
	f := newTokenFixture(t)
	token := f.accessToken()
	f.tokens.denylist = table.New[JTI](dynamotest.Down(), DenylistTable)
	if _, err := f.authenticate(token); err == nil {
		t.Error("a token was accepted without a look at the denylist")
	}
}

// Two instances that start at the same moment must agree on one key.
func TestSigningKeyIsCreatedOnce(t *testing.T) {
	f := newTokenFixture(t)
	instances := make([]*Tokens, 8)
	var wg sync.WaitGroup
	for i := range instances {
		instances[i] = NewTokens(f.cfg)
		wg.Go(func() {
			if _, err := instances[i].signing.get(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, in := range instances[1:] {
		if !in.signing.key.Equal(instances[0].signing.key) {
			t.Fatal("two instances have different signing keys")
		}
	}
	rec, err := f.cfg.Admin.Get(context.Background(), signingKeyName)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rec.Ciphertext), string(instances[0].signing.key.Seed())) {
		t.Fatal("the signing key is stored in plain text")
	}
}
