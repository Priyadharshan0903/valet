// Package runner is the local helper behind "valetctl run" (PLAN.md section
// 6.3). It starts a command whose API calls go through Valet, with no change to
// the command. It runs on the caller's machine and never sees a real key.
package runner

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/valeturl"
)

// Broker is how the helper talks to Valet. An answer that is not a success is a
// *RejectedError. Any other error means that Valet could not be reached.
type Broker interface {
	Catalog(ctx context.Context) ([]api.CatalogEntry, error)
	Do(ctx context.Context, req api.ProxyRequest) (*api.ProxyResponse, error)
}

// RejectedError is a refusal by Valet itself, not by the destination.
type RejectedError struct{ Problem api.Problem }

func (e *RejectedError) Error() string {
	return fmt.Sprintf("Valet refused: %s (%s)", e.Problem.Detail, e.Problem.Code)
}

// DevBroker logs in with the temporary dev token. Phase 5b replaces it.
type DevBroker struct {
	base  *url.URL
	token string
	http  *http.Client
}

var _ Broker = (*DevBroker)(nil)

// NewDevBroker refuses a Valet URL that is neither https nor loopback (E5).
func NewDevBroker(rawURL, token string) (*DevBroker, error) {
	base, err := valeturl.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	return &DevBroker{base: base, token: token, http: &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (b *DevBroker) Catalog(ctx context.Context) ([]api.CatalogEntry, error) {
	var out []api.CatalogEntry
	return out, b.call(ctx, "GET", "/v1/catalog", nil, &out)
}

func (b *DevBroker) Do(ctx context.Context, req api.ProxyRequest) (*api.ProxyResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	out := new(api.ProxyResponse)
	return out, b.call(ctx, "POST", "/v1/proxy", body, out)
}

func (b *DevBroker) call(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, b.base.String()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	resp, err := b.http.Do(req)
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
			return fmt.Errorf("unexpected status %d from Valet", resp.StatusCode)
		}
		return &RejectedError{Problem: p}
	}
	return json.Unmarshal(raw, out)
}
