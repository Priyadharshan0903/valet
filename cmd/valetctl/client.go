package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/valeturl"
)

const defaultURL = "http://127.0.0.1:8787"

// adminClient calls /cli/admin.
type adminClient struct {
	base *url.URL
	http *http.Client
}

func (c *cli) url() string {
	if u := c.getenv("VALET_URL"); u != "" {
		return u
	}
	return defaultURL
}

func (c *cli) admin() (*adminClient, error) {
	base, err := valeturl.Parse(c.url())
	if err != nil {
		return nil, fmt.Errorf("VALET_URL: %w", err)
	}
	return &adminClient{base: base, http: &http.Client{
		Timeout: 30 * time.Second,
		// A redirect could send a secret value to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// call sends body, if any, and decodes a successful answer into out, if any.
func (a *adminClient) call(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, a.base.String()+"/cli/admin"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach Valet: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("read the answer from Valet: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var p problem.Problem
		if json.Unmarshal(raw, &p) != nil || p.Code == "" {
			return fmt.Errorf("unexpected status %d from Valet", resp.StatusCode)
		}
		return fmt.Errorf("%s (%s)", p.Detail, p.Code)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("unexpected answer from Valet: %w", err)
	}
	return nil
}
