package valet

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/valettest"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// startRisky runs a Valet where every DELETE needs approval. calls counts what
// reaches the destination.
func startRisky(t *testing.T) (*valettest.Server, *Client, *atomic.Int32) {
	calls := new(atomic.Int32)
	srv, c := start(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusNoContent) })
	srv.SetSecret(t, "GITHUB_TOKEN", valettest.RealKey, vault.Policy{AllowedHosts: []string{"example.com"}, ApprovalRoutes: []string{"DELETE /repos/*"}})
	return srv, c, calls
}

var risky = ProxyRequest{Method: "DELETE", URL: "https://example.com/repos/app", Headers: map[string]string{"Authorization": "Bearer {{secret:GITHUB_TOKEN}}"}}

func wantError(t *testing.T, err error, code string) {
	t.Helper()
	if e, ok := errors.AsType[*Error](err); !ok || e.Status != http.StatusForbidden || e.Code != code || e.ApprovalID == "" {
		t.Errorf("err = %v, want a 403 %s with the approval's ID", err, code)
	}
}

func TestProxyWaitsForApproval(t *testing.T) {
	srv, c, calls := startRisky(t)
	var asked atomic.Int32
	c.OnApproval = func(id string, req ProxyRequest) {
		if id != "" && req.Method == "DELETE" {
			asked.Add(1)
		}
	}
	go srv.Decide(t, true)
	resp, err := c.Proxy(context.Background(), risky)
	if err != nil || resp.Status != http.StatusNoContent || calls.Load() != 1 || asked.Load() != 1 {
		t.Fatalf("resp = %+v, err = %v, %d calls, asked %d times", resp, err, calls.Load(), asked.Load())
	}
	go srv.Decide(t, false)
	_, err = c.Proxy(context.Background(), risky)
	wantError(t, err, "approval_denied")
	if calls.Load() != 1 {
		t.Errorf("%d calls after a denial", calls.Load())
	}
}

func TestProxyStopsWaiting(t *testing.T) {
	_, c, calls := startRisky(t)
	c.ApprovalWait = 50 * time.Millisecond
	_, err := c.Proxy(context.Background(), risky)
	wantError(t, err, "approval_timeout")

	c.ApprovalWait = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Proxy(ctx, risky); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a cancelled caller: %v", err)
	}
	if calls.Load() != 0 {
		t.Errorf("%d calls without approval", calls.Load())
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// An approval that arrives after the wait is over must not send the request.
func TestProxyStopsWaitingDuringASlowCheck(t *testing.T) {
	srv, c, calls := startRisky(t)
	c.ApprovalWait = firstPoll + 200*time.Millisecond
	c.http.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			srv.Decide(t, true)
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	_, err := c.Proxy(context.Background(), risky)
	wantError(t, err, "approval_timeout")
	if calls.Load() != 0 {
		t.Error("the request was sent after the wait was over")
	}
}

func TestRevokedWhileWaiting(t *testing.T) {
	srv, c, calls := startRisky(t)
	c.OnApproval = func(string, ProxyRequest) {
		srv.Decide(t, true)
		if _, err := srv.Clients.Revoke(context.Background(), c.key.ClientID()); err != nil {
			t.Error(err)
		}
	}
	_, err := c.Proxy(context.Background(), risky)
	if e, ok := errors.AsType[*Error](err); !ok || e.Status != http.StatusUnauthorized || calls.Load() != 0 {
		t.Errorf("err = %v, %d calls; want a 401 and none", err, calls.Load())
	}
}

func TestAnotherClientCannotSeeOrUseAnApproval(t *testing.T) {
	srv, c, calls := startRisky(t)
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Clients.Create(context.Background(), "other", key.Public(), clients.Scope{Secrets: []string{"GITHUB_TOKEN"}, RateLimitPerMin: 60}); err != nil {
		t.Fatal(err)
	}
	other, err := New(srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	c.OnApproval = func(id string, _ ProxyRequest) {
		srv.Decide(t, true)
		for what, err := range map[string]error{
			"see": other.call(context.Background(), "GET", "/v1/approvals/"+id, "", nil, new(any)),
			"use": other.call(context.Background(), "POST", "/v1/proxy", id, []byte(`{"method":"DELETE","url":"https://example.com/repos/app","headers":{"Authorization":"Bearer {{secret:GITHUB_TOKEN}}"}}`), new(any)),
		} {
			if e, ok := errors.AsType[*Error](err); !ok || e.Code != "approval_not_found" || e.Status != http.StatusNotFound {
				t.Errorf("another client could %s it: %v", what, err)
			}
		}
	}
	if _, err := c.Proxy(context.Background(), risky); err != nil || calls.Load() != 1 {
		t.Errorf("the right client: %v, %d calls", err, calls.Load())
	}
}
