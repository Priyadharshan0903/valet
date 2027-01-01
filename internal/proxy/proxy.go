// Package proxy serves POST /v1/proxy: it checks a request that holds
// placeholders, puts the real keys in, calls the destination and scrubs the
// answer.
package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/ratelimit"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const (
	MaxRequestBody = 1 << 20

	// MaxResponseBody keeps an answer under Lambda's 6 MB limit, because base64
	// adds a third.
	MaxResponseBody = 4 << 20

	// maxJSON leaves room for base64 or JSON escapes around the largest body.
	maxJSON = 4 << 20

	// totalTimeout stays under API Gateway's 30 s.
	totalTimeout = 25 * time.Second
)

// Handler runs the pipeline. The order is fixed (PLAN.md section 3) and any
// failure stops the request:
//
//	identity, rate limit, parse, policy, approval, audit, decrypt, inject,
//	forward, redact
type Handler struct {
	Config
	transport http.RoundTripper
	timeout   time.Duration
}

// Config lists what a Handler needs. All fields but Approvals are required.
type Config struct {
	Auth    auth.Authenticator
	Limits  *ratelimit.Limiter
	Secrets *vault.Opener
	Audit   *audit.Log
	Log     *slog.Logger

	// Approvals is nil if there is no dashboard to approve anything in. Routes that
	// need approval are closed then.
	Approvals *approval.Store
	// Waiting tells the owner about a new request. It may be nil. If it fails, the
	// request still waits.
	Waiting func(ctx context.Context, client, method, host string) error

	// Transport has its own type, so no other way out can be plugged in by
	// mistake. The handler calls it directly, not through an http.Client, so
	// redirects are never followed (F4).
	Transport *ssrf.Transport
}

func New(c Config) *Handler {
	return &Handler{Config: c, transport: c.Transport, timeout: totalTimeout}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := rand.Text()
	w.Header().Set("Valet-Request-Id", id)
	log := h.Log.With("request_id", id)

	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()

	client, err := h.Auth.Authenticate(r)
	if err != nil {
		// Strangers go to the log only, so they cannot fill the table.
		log.Info("proxy request", "client_id", "", "decision", audit.Denied(problem.From(err).Code),
			"latency_ms", time.Since(start).Milliseconds(), "source_ip", sourceIP(r))
		problem.WriteError(w, log, err)
		return
	}
	c := &call{
		log:    log.With("client_id", client.ID),
		client: client,
		entry:  audit.Entry{ID: id, Time: start, ClientID: client.ID, ClientName: client.Name, SourceIP: sourceIP(r)},
	}
	resp, err := h.run(ctx, c, w, r)
	h.record(ctx, c, start, resp, err)
	if err != nil {
		problem.WriteError(w, c.log, err)
		return
	}
	if c.pending != nil {
		if err := httpjson.Write(w, http.StatusAccepted, c.pending); err != nil {
			problem.WriteError(w, c.log, err)
		}
		return
	}
	resp.RequestID = id
	if err := httpjson.Write(w, http.StatusOK, resp); err != nil {
		problem.WriteError(w, c.log, err)
	}
}

// call is one request of a verified client.
type call struct {
	log     *slog.Logger
	client  auth.Client
	entry   audit.Entry
	sent    bool                 // the destination may have been contacted
	pending *api.ApprovalPending // set if the request now waits for the owner
}

func (h *Handler) run(ctx context.Context, c *call, w http.ResponseWriter, r *http.Request) (*api.ProxyResponse, error) {
	if err := h.Limits.Allow(ctx, c.client.ID, c.client.RateLimit); err != nil {
		return nil, err
	}
	out, err := parse(w, r)
	c.entry.Method, c.entry.Host, c.entry.SecretNames = out.method, out.host, out.secretNames()
	c.entry.Path = maskPath(out.path)
	if err != nil {
		return nil, err
	}
	records, err := h.load(ctx, c.client, out.uses)
	if err != nil {
		return nil, err
	}
	decision, err := policy.Check(c.client.Scope, func(name string) (vault.Policy, bool) {
		rec, ok := records[name]
		return rec.Policy, ok
	}, out.policyRequest())
	if err != nil {
		return nil, err
	}
	if ids := r.Header.Values(api.ApprovalHeader); decision.NeedsApproval || len(ids) > 0 {
		if done, err := h.approve(ctx, c, out, ids); err != nil || !done {
			return nil, err
		}
	}

	// Without a record there is no request (L1).
	c.entry.Decision = audit.Allowed
	if err := h.Audit.Write(ctx, c.entry); err != nil {
		return nil, err
	}

	// Nothing is decrypted before this line.
	filled, scrub, err := h.inject(ctx, out, records)
	if err != nil {
		return nil, err
	}
	c.sent = true
	resp, err := h.forward(ctx, c.log, out.method, filled, scrub)
	h.markUsed(ctx, c.log, records)
	return resp, err
}

// maskPath hides a key that someone put in a path by mistake. That works only for
// keys in a well-known format, because Valet does not know any other value here.
func maskPath(path string) string {
	r := newRedactor(nil)
	if decoded, err := url.PathUnescape(path); err == nil && r.string(decoded) != decoded {
		return r.string(decoded)
	}
	return r.string(path)
}

// record writes the final audit entry. For an allowed request it replaces the
// one that was written before forwarding.
func (h *Handler) record(ctx context.Context, c *call, start time.Time, resp *api.ProxyResponse, err error) {
	c.entry.LatencyMS = max(time.Since(start).Milliseconds(), 1) // 0 means it is still running
	if err != nil {
		// The network guard can still say no after the request was let through. Any
		// other error after that point means the destination failed.
		if p := problem.From(err); !c.sent || p.Status == http.StatusForbidden {
			c.entry.Decision = audit.Denied(p.Code)
		}
	} else if c.pending != nil {
		c.entry.Decision = audit.Pending
	} else {
		c.entry.UpstreamStatus = resp.Status
	}
	c.log.Info("proxy request", "decision", c.entry.Decision, "latency_ms", c.entry.LatencyMS, "source_ip", c.entry.SourceIP)

	// The caller may have hung up, but the entry still counts.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := h.Audit.Write(ctx, c.entry); err != nil {
		c.log.Error("could not write the audit entry", "error", err)
	}
}

// sourceIP is the address of the caller. Locally it comes from the connection,
// and on Lambda from API Gateway, which the adapter puts in the same field.
// X-Forwarded-For is never used, because the caller can write anything there.
func sourceIP(r *http.Request) string {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap().String()
	}
	if addr, err := netip.ParseAddr(r.RemoteAddr); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

// load reads the sealed records that the client's scope allows. Names outside
// the scope are not even looked up.
func (h *Handler) load(ctx context.Context, c auth.Client, uses []placeholder.Use) (map[string]vault.SecretRecord, error) {
	records := map[string]vault.SecretRecord{}
	for _, u := range uses {
		if _, done := records[u.Secret]; done || !c.Scope.Allows(u.Secret) {
			continue
		}
		rec, err := h.Secrets.Load(ctx, u.Secret)
		if errors.Is(err, vault.ErrNotFound) {
			continue // policy.Check answers this like a secret outside the scope
		}
		if err != nil {
			return nil, err
		}
		records[u.Secret] = rec
	}
	return records, nil
}

// inject decrypts each secret, fills the placeholders and prepares the
// redactor. The decrypted values are zeroed before it returns (S5). The copies
// inside the filled request live until it has been sent.
func (h *Handler) inject(ctx context.Context, out *outbound, records map[string]vault.SecretRecord) (placeholder.Request, *redactor, error) {
	values := make(map[string][]byte, len(records))
	defer func() {
		for _, v := range values {
			vault.Zero(v)
		}
	}()
	for _, u := range out.uses {
		if _, done := values[u.Secret]; done {
			continue
		}
		v, err := h.Secrets.Value(ctx, records[u.Secret])
		if err != nil {
			return placeholder.Request{}, nil, err
		}
		values[u.Secret] = v
	}
	filled, err := placeholder.Fill(out.Request, values)
	if unsafe, ok := errors.AsType[*placeholder.UnsafeValueError](err); ok {
		return placeholder.Request{}, nil, problem.New(http.StatusUnprocessableEntity, "secret_not_usable", capitalise(unsafe.Error())+".")
	}
	if errors.Is(err, placeholder.ErrTooLarge) {
		return placeholder.Request{}, nil, problem.New(http.StatusRequestEntityTooLarge, "request_too_large", capitalise(err.Error())+".")
	}
	if err != nil {
		return placeholder.Request{}, nil, err
	}
	return filled, newRedactor(values), nil
}

// markUsed updates last_used_at. It is only for display, so a failure is logged
// and the request goes on.
func (h *Handler) markUsed(ctx context.Context, log *slog.Logger, records map[string]vault.SecretRecord) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	for _, rec := range records {
		if err := h.Secrets.Used(ctx, rec); err != nil {
			log.Warn("could not update last_used_at", "name", rec.Name, "error", err)
		}
	}
}
