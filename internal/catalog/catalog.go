// Package catalog serves GET /v1/catalog: what the calling client may use.
package catalog

import (
	"log/slog"
	"net/http"
	"slices"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/ratelimit"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

type Handler struct {
	auth    auth.Authenticator
	limits  *ratelimit.Limiter
	secrets *vault.Secrets
	log     *slog.Logger
}

func New(a auth.Authenticator, limits *ratelimit.Limiter, secrets *vault.Secrets, log *slog.Logger) *Handler {
	return &Handler{auth: a, limits: limits, secrets: secrets, log: log}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	entries, err := h.entries(r)
	if err == nil {
		err = httpjson.Write(w, http.StatusOK, entries)
	}
	if err != nil {
		problem.WriteError(w, h.log, err)
	}
}

func (h *Handler) entries(r *http.Request) ([]api.CatalogEntry, error) {
	client, err := h.auth.Authenticate(r)
	if err != nil {
		return nil, err
	}
	if err := h.limits.Allow(r.Context(), client.ID, client.RateLimit); err != nil {
		return nil, err
	}
	metas, err := h.secrets.List(r.Context())
	if err != nil {
		return nil, err
	}
	out := []api.CatalogEntry{}
	for _, m := range metas {
		if client.Scope.Allows(m.Name) {
			out = append(out, entry(m))
		}
	}
	return out, nil
}

func entry(m vault.SecretMeta) api.CatalogEntry {
	ph := "{{secret:" + m.Name + "}}"
	example := "Authorization: Bearer " + ph
	if in := m.Policy.AllowedIn; !slices.Contains(in, vault.InHeaders) {
		example = "https://" + m.Policy.AllowedHosts[0] + "/?key=" + ph
		if !slices.Contains(in, vault.InQuery) {
			example = "body: " + ph
		}
	}
	return api.CatalogEntry{
		Name: m.Name, Placeholder: ph, Example: example,
		AllowedHosts: m.Policy.AllowedHosts, AllowedRoutes: m.Policy.AllowedRoutes, AllowedIn: m.Policy.AllowedIn,
	}
}
