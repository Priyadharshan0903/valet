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
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/policy"
	"github.com/Priyadharshan0903/valet/internal/problem"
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
//	identity, parse, policy, decrypt, inject, forward, redact
type Handler struct {
	auth      auth.Authenticator
	secrets   *vault.Opener
	transport http.RoundTripper
	log       *slog.Logger
	timeout   time.Duration
}

// New builds a Handler. It takes the guarded transport by its own type, so no
// other way out can be plugged in by mistake. The handler calls it directly, not
// through an http.Client, so redirects are never followed (F4).
func New(a auth.Authenticator, secrets *vault.Opener, transport *ssrf.Transport, log *slog.Logger) *Handler {
	return &Handler{auth: a, secrets: secrets, transport: transport, log: log, timeout: totalTimeout}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := rand.Text()
	w.Header().Set("Valet-Request-Id", id)
	log := h.log.With("request_id", id)

	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()

	resp, err := h.run(ctx, log, w, r)
	if err != nil {
		problem.WriteError(w, log, err)
		return
	}
	resp.RequestID = id
	if err := httpjson.Write(w, http.StatusOK, resp); err != nil {
		problem.WriteError(w, log, err)
	}
}

func (h *Handler) run(ctx context.Context, log *slog.Logger, w http.ResponseWriter, r *http.Request) (*api.ProxyResponse, error) {
	client, err := h.auth.Authenticate(r)
	if err != nil {
		return nil, err
	}
	out, err := parse(w, r)
	if err != nil {
		return nil, err
	}
	records, err := h.load(ctx, client, out.uses)
	if err != nil {
		return nil, err
	}
	decision, err := policy.Check(client.Scope, func(name string) (vault.Policy, bool) {
		rec, ok := records[name]
		return rec.Policy, ok
	}, out.policyRequest())
	if err != nil {
		return nil, err
	}
	if decision.NeedsApproval {
		// Phase 9 adds approvals. Until then, a route that needs one is closed.
		return nil, problem.New(http.StatusForbidden, "approval_required",
			"This route needs the owner's approval, which Valet cannot ask for yet.")
	}

	// Nothing is decrypted before this line.
	filled, scrub, err := h.inject(ctx, out, records)
	if err != nil {
		return nil, err
	}
	resp, err := h.forward(ctx, log, out.method, filled, scrub)
	h.markUsed(ctx, log, records)
	return resp, err
}

// load reads the sealed records that the client's scope allows. Names outside
// the scope are not even looked up.
func (h *Handler) load(ctx context.Context, c auth.Client, uses []placeholder.Use) (map[string]vault.SecretRecord, error) {
	records := map[string]vault.SecretRecord{}
	for _, u := range uses {
		if _, done := records[u.Secret]; done || !c.Scope.Allows(u.Secret) {
			continue
		}
		rec, err := h.secrets.Load(ctx, u.Secret)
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
		v, err := h.secrets.Value(ctx, records[u.Secret])
		if err != nil {
			return placeholder.Request{}, nil, err
		}
		values[u.Secret] = v
	}
	filled, err := placeholder.Fill(out.Request, values)
	if unsafe, ok := errors.AsType[*placeholder.UnsafeValueError](err); ok {
		return placeholder.Request{}, nil, problem.New(http.StatusUnprocessableEntity, "secret_not_usable", capitalise(unsafe.Error())+".")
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
		if err := h.secrets.Used(ctx, rec); err != nil {
			log.Warn("could not update last_used_at", "name", rec.Name, "error", err)
		}
	}
}
