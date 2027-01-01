// Package valet is the Go client of Valet, a self-hosted credential broker.
package valet

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/dpop"
	"github.com/Priyadharshan0903/valet/internal/valeturl"
)

// refreshBefore is how early a token is replaced, so it cannot expire on the
// way.
const refreshBefore = time.Minute

// The types of Valet's API.
type (
	CatalogEntry  = api.CatalogEntry
	ProxyRequest  = api.ProxyRequest
	ProxyResponse = api.ProxyResponse
)

// Error is a refusal by Valet. Code is stable, for example
// "secret_not_permitted".
type Error struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter time.Duration // set with "rate_limited"
}

func (e *Error) Error() string { return fmt.Sprintf("valet: %s (%s)", e.Detail, e.Code) }

// Client talks to Valet as one registered client. It is safe for concurrent use.
type Client struct {
	base *url.URL
	key  *Key
	http *http.Client
	now  func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// New returns a client for the Valet at baseURL, which must use https unless it
// is a loopback address.
func New(baseURL string, key *Key) (*Client, error) {
	base, err := valeturl.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("valet: %w", err)
	}
	return &Client{base: base, key: key, now: time.Now, http: &http.Client{
		Timeout: 30 * time.Second,
		// Valet never redirects, and a redirect would carry credentials away.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Catalog lists the secrets this client may use, and where. It never holds a
// value.
func (c *Client) Catalog(ctx context.Context) ([]CatalogEntry, error) {
	var out []CatalogEntry
	return out, c.call(ctx, http.MethodGet, "/v1/catalog", nil, &out)
}

// Proxy sends one request through Valet. Write {{secret:NAME}} where the key
// belongs. An answer of the destination, whatever its status, is not an error.
func (c *Client) Proxy(ctx context.Context, req ProxyRequest) (*ProxyResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	out := new(ProxyResponse)
	if err := c.call(ctx, http.MethodPost, "/v1/proxy", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

// call sends a request with an access token. After a 401 it tries once more,
// with a new token and a new proof. That is safe for any request, because a 401
// means that nothing was forwarded.
func (c *Client) call(ctx context.Context, method, path string, body []byte, out any) error {
	token, err := c.accessToken(ctx, "")
	if err != nil {
		return err
	}
	err = c.send(ctx, method, path, token, body, out)
	if e, ok := errors.AsType[*Error](err); !ok || e.Status != http.StatusUnauthorized {
		return err
	}
	if token, err = c.accessToken(ctx, token); err != nil {
		return err
	}
	return c.send(ctx, method, path, token, body, out)
}

// accessToken returns a live token, but never the refused one. It gets a new
// token shortly before the old one expires. Callers that arrive together share
// one refresh.
func (c *Client) accessToken(ctx context.Context, refused string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.token != refused && c.now().Before(c.expires.Add(-refreshBefore)) {
		return c.token, nil
	}
	const path = "/v1/token"
	assertion, err := c.key.assertion(c.base.String()+path, c.now())
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(api.TokenRequest{ClientAssertion: assertion})
	if err != nil {
		return "", err
	}
	var out api.TokenResponse
	if err := c.send(ctx, http.MethodPost, path, "", body, &out); err != nil {
		return "", err
	}
	c.token, c.expires = out.AccessToken, c.now().Add(time.Duration(out.ExpiresIn)*time.Second)
	return c.token, nil
}

// send makes one request with a new DPoP proof and decodes the answer into out.
// A refusal becomes an *Error.
func (c *Client) send(ctx context.Context, method, path, token string, body []byte, out any) error {
	target := c.base.String() + path
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	proof, err := dpop.NewProof(c.key.private, method, target, token, c.now())
	if err != nil {
		return err
	}
	req.Header.Set(dpop.Header, proof)
	if token != "" {
		req.Header.Set("Authorization", dpop.Scheme+" "+token)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var p api.Problem
		if json.Unmarshal(raw, &p) != nil || p.Code == "" {
			return fmt.Errorf("valet: unexpected status %d", resp.StatusCode)
		}
		wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return &Error{Status: resp.StatusCode, Code: p.Code, Detail: p.Detail, RetryAfter: time.Duration(wait) * time.Second}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("valet: unexpected answer: %w", err)
	}
	return nil
}
