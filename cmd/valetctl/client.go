package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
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
	sign signer // nil for a Valet on this machine, which needs no login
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
	a := &adminClient{base: base, http: &http.Client{
		Timeout: 30 * time.Second,
		// A redirect could send a secret value to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if !valeturl.IsLoopback(base.Hostname()) {
		a.sign = sigV4(cmp.Or(c.getenv("VALET_AWS_REGION"), defaultRegion))
	}
	return a, nil
}

// notDone is an error after which Valet has certainly changed nothing: it refused
// the request or never got it. After any other error, nobody knows.
type notDone struct{ error }

func (e notDone) Unwrap() error { return e.error }

// call sends body, if any, and decodes a successful answer into out, if any.
func (a *adminClient) call(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, a.base.String()+"/cli/admin"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.sign != nil {
		if err := a.sign(ctx, req, body); err != nil {
			return notDone{err}
		}
	}
	resp, err := a.http.Do(req)
	if err != nil {
		if op, ok := errors.AsType[*net.OpError](err); ok && op.Op == "dial" {
			return notDone{fmt.Errorf("cannot reach Valet: %w", err)}
		}
		return fmt.Errorf("no answer from Valet: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("read the answer from Valet: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var p problem.Problem
		if json.Unmarshal(raw, &p) != nil || p.Code == "" {
			if a.sign != nil && resp.StatusCode == http.StatusForbidden {
				return notDone{errors.New("AWS refused the request: check AWS_PROFILE, VALET_AWS_REGION and that the profile may call execute-api:Invoke")}
			}
			return fmt.Errorf("unexpected status %d from Valet", resp.StatusCode)
		}
		err := fmt.Errorf("%s (%s)", p.Detail, p.Code)
		if resp.StatusCode < 500 {
			return notDone{err}
		}
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("unexpected answer from Valet: %w", err)
	}
	return nil
}
