// Package valet is the Go client of Valet, a self-hosted credential broker.
package valet

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/valeturl"
)

// refreshBefore is how early a token is replaced, so it cannot expire on the
// way.
const refreshBefore = time.Minute

// Error is a refusal by Valet. Code is stable, for example
// "secret_not_permitted".
type Error struct {
	Status int
	Code   string
	Detail string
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

// accessToken returns a live token and gets a new one shortly before the old one
// expires. Callers that arrive together share one refresh.
func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.expires.Add(-refreshBefore)) {
		return c.token, nil
	}
	tokenURL := c.base.String() + "/v1/token"
	assertion, err := c.key.assertion(tokenURL, c.now())
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(api.TokenRequest{ClientAssertion: assertion})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	var out api.TokenResponse
	if err := c.do(req, &out); err != nil {
		return "", err
	}
	c.token, c.expires = out.AccessToken, c.now().Add(time.Duration(out.ExpiresIn)*time.Second)
	return c.token, nil
}

// do sends req and decodes the answer into out. A refusal becomes an *Error.
func (c *Client) do(req *http.Request, out any) error {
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
		return &Error{Status: resp.StatusCode, Code: p.Code, Detail: p.Detail}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("valet: unexpected answer: %w", err)
	}
	return nil
}
