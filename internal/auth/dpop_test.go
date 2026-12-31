package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/dpop"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

func (f *tokenFixture) proof(key ed25519.PrivateKey, method, path, token string) string {
	f.t.Helper()
	p, err := dpop.NewProof(key, method, publicURL+path, token, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// try sends GET /v1/catalog with any credentials.
func (f *tokenFixture) try(authorization string, proofs ...string) error {
	r := httptest.NewRequest("GET", "/v1/catalog?page=2", nil)
	r.Host = "evil.example" // the proof is checked against the public URL, never this
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	for _, p := range proofs {
		r.Header.Add("DPoP", p)
	}
	_, err := f.tokens.Authenticate(r)
	return err
}

func TestAStolenTokenIsUselessWithoutTheKey(t *testing.T) {
	f := newTokenFixture(t)
	token := f.accessToken()
	otherKey, _ := f.register("other")

	good := func() dpop.Claims {
		return dpop.Claims{
			Method: "GET", URL: publicURL + "/v1/catalog", ID: rand.Text(),
			IssuedAt: jwt.NewNumericDate(f.now), TokenHash: dpop.HashToken(token),
		}
	}
	with := func(change func(*dpop.Claims)) string {
		c := good()
		change(&c)
		p, err := dpop.Sign(f.key, c)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	unchanged := func(*dpop.Claims) {}
	if err := f.try("DPoP "+token, with(unchanged)); err != nil {
		t.Fatalf("a good proof was refused: %v", err)
	}
	if err := f.try("DPoP "+token, with(func(c *dpop.Claims) { c.URL += "?page=2#top" })); err != nil {
		t.Errorf("a proof with a query was refused, but only the path counts: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// raw builds a proof with any header, such as one that holds a private key.
	raw := func(header map[string]any) string {
		h, _ := json.Marshal(header)
		c, _ := json.Marshal(good())
		enc := base64.RawURLEncoding
		input := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
		return input + "." + enc.EncodeToString(ed25519.Sign(f.key, []byte(input)))
	}
	pub := base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey))
	publicJWK := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": pub}
	if err := f.try("DPoP "+token, raw(map[string]any{"alg": "EdDSA", "typ": dpop.Type, "jwk": publicJWK})); err != nil {
		t.Fatalf("a hand-made good proof was refused, so the cases below prove nothing: %v", err)
	}
	byOther, err := dpop.Sign(otherKey, good())
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		authorization string
		proofs        []string
	}{
		"no proof":                       {"DPoP " + token, nil},
		"two proofs":                     {"DPoP " + token, []string{with(unchanged), with(unchanged)}},
		"empty proof":                    {"DPoP " + token, []string{""}},
		"sent as Bearer":                 {"Bearer " + token, []string{with(unchanged)}},
		"no token":                       {"", []string{with(unchanged)}},
		"signed by another client":       {"DPoP " + token, []string{byOther}},
		"for another URL":                {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.URL = publicURL + "/v1/proxy" })}},
		"for the Host header":            {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.URL = "https://evil.example/v1/catalog" })}},
		"for http":                       {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.URL = "http://api.example.com/v1/catalog" })}},
		"for another method":             {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.Method = "POST" })}},
		"for another token":              {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.TokenHash = dpop.HashToken("x") })}},
		"no token hash":                  {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.TokenHash = "" })}},
		"old iat":                        {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.IssuedAt = jwt.NewNumericDate(f.now.Add(-61 * time.Second)) })}},
		"future iat":                     {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.IssuedAt = jwt.NewNumericDate(f.now.Add(61 * time.Second)) })}},
		"no iat":                         {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.IssuedAt = nil })}},
		"no jti":                         {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.ID = "" })}},
		"huge jti":                       {"DPoP " + token, []string{with(func(c *dpop.Claims) { c.ID = strings.Repeat("a", 129) })}},
		"wrong typ":                      {"DPoP " + token, []string{raw(map[string]any{"alg": "EdDSA", "typ": "JWT", "jwk": publicJWK})}},
		"no jwk":                         {"DPoP " + token, []string{raw(map[string]any{"alg": "EdDSA", "typ": dpop.Type})}},
		"private key in the header":      {"DPoP " + token, []string{raw(map[string]any{"alg": "EdDSA", "typ": dpop.Type, "jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": pub, "d": base64.RawURLEncoding.EncodeToString(f.key.Seed())}})}},
		"alg none":                       {"DPoP " + token, []string{raw(map[string]any{"alg": "none", "typ": dpop.Type, "jwk": publicJWK})}},
		"RS256":                          {"DPoP " + token, []string{signJWT(t, jose.RS256, rsaKey, dpop.Type, good())}},
		"the right jwk, a bad signature": {"DPoP " + token, []string{tamper(with(unchanged))}},
	}
	for name, tt := range tests {
		err := f.try(tt.authorization, tt.proofs...)
		p, ok := errors.AsType[*problem.Problem](err)
		if !ok || p.Status != http.StatusUnauthorized {
			t.Errorf("%s: err = %v, want 401", name, err)
			continue
		}
		if !strings.HasPrefix(p.Header.Get("WWW-Authenticate"), "DPoP ") {
			t.Errorf("%s: no WWW-Authenticate header", name)
		}
	}
}

// tamper changes the claims but keeps the signature.
func tamper(proof string) string {
	parts := strings.Split(proof, ".")
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(claims), `"jti":"`, `"jti":"x`, 1)))
	return strings.Join(parts, ".")
}

// Of many copies of one proof, exactly one gets through.
func TestProofIsSingleUse(t *testing.T) {
	f := newTokenFixture(t)
	token := f.accessToken()
	proof := f.proof(f.key, "GET", "/v1/catalog", token)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if f.try("DPoP "+token, proof) == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if n := ok.Load(); n != 1 {
		t.Fatalf("the same proof worked %d times", n)
	}
}

// An ID is remembered for longer than its proof is valid, also for a proof that
// is dated as far ahead as allowed.
func TestReplayMemoryOutlivesTheProof(t *testing.T) {
	if replayTTL <= 2*proofLifetime || replayTTL <= assertionLifetime+2*clockSkew {
		t.Fatal("an ID can be forgotten while it still works")
	}
}

func TestTokenEndpointNeedsTheClientsProof(t *testing.T) {
	f := newTokenFixture(t)
	otherKey, _ := f.register("other")
	for name, proofs := range map[string][]string{
		"none":           nil,
		"another client": {f.proof(otherKey, "POST", "/v1/token", "")},
		"another path":   {f.proof(f.key, "POST", "/v1/proxy", "")},
		"with a token":   {f.proof(f.key, "POST", "/v1/token", "x")},
	} {
		body, _ := json.Marshal(api.TokenRequest{ClientAssertion: signJWT(t, jose.EdDSA, f.key, "JWT", f.claims())})
		r := httptest.NewRequest("POST", "/v1/token", strings.NewReader(string(body)))
		for _, p := range proofs {
			r.Header.Add("DPoP", p)
		}
		rec := httptest.NewRecorder()
		f.tokens.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_dpop_proof") ||
			!strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "DPoP ") {
			t.Errorf("%s: %d %v %s, want 401 invalid_dpop_proof", name, rec.Code, rec.Header(), rec.Body)
		}
	}
}

// A replay table that does not answer must not let anyone in.
func TestNoReplayTableMeansNoAccess(t *testing.T) {
	f := newTokenFixture(t)
	token := f.accessToken()
	down := dynamodb.New(dynamodb.Options{
		Region: "local", BaseEndpoint: aws.String("http://127.0.0.1:1"), RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("TESTONLY", "TESTONLY", ""),
	})
	f.tokens.replays = table.New[JTI](down, ReplayTable)
	if err := f.try("DPoP "+token, f.proof(f.key, "GET", "/v1/catalog", token)); err == nil {
		t.Fatal("the request was accepted")
	}
}
