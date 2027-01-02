package approval

import (
	"log/slog"
	"net/http"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/ratelimit"
)

// checksPerMinute is separate from the client's own limit, so that waiting does
// not use up its requests.
const checksPerMinute = 120

// Handler serves GET /v1/approvals/{id}, where a client waits for the answer.
type Handler struct {
	Auth   auth.Authenticator
	Limits *ratelimit.Limiter
	Store  *Store
	Log    *slog.Logger
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	problem.Handler(h.Log, h.serve).ServeHTTP(w, r)
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request) error {
	client, err := h.Auth.Authenticate(r)
	if err != nil {
		return err
	}
	if err := h.Limits.Allow(r.Context(), "approvals#"+client.ID, checksPerMinute); err != nil {
		return err
	}
	a, err := h.Store.Get(r.Context(), client.ID, r.PathValue("id"))
	if err != nil {
		return err
	}
	return httpjson.Write(w, http.StatusOK, api.ApprovalStatus{Status: string(a.Status)})
}
