// Package admin holds the owner's API: secrets, clients and the audit log for now,
// approvals later. The same handlers serve valetctl under /cli/admin and, from
// phase 8, the dashboard under /admin. The caller of Handler must put the right
// login check in front of it.
package admin

import (
	"log/slog"
	"net"
	"net/http"

	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/valeturl"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

type API struct {
	log     *slog.Logger
	secrets *vault.Secrets
	clients *clients.Registry
	audit   *audit.Log
}

func New(log *slog.Logger, secrets *vault.Secrets, clients *clients.Registry, audit *audit.Log) *API {
	return &API{log: log, secrets: secrets, clients: clients, audit: audit}
}

// Handler serves paths such as /secrets. Mount it with http.StripPrefix.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /secrets", a.handle(a.listSecrets))
	mux.Handle("PUT /secrets/{name}", a.handle(a.putSecret))
	mux.Handle("PATCH /secrets/{name}/policy", a.handle(a.setPolicy))
	mux.Handle("DELETE /secrets/{name}", a.handle(a.deleteSecret))
	mux.Handle("GET /clients", a.handle(a.listClients))
	mux.Handle("POST /clients", a.handle(a.createClient))
	mux.Handle("PATCH /clients/{id}/scope", a.handle(a.setClientScope))
	mux.Handle("POST /clients/{id}/revoke", a.handle(a.revokeClient))
	mux.Handle("GET /audit", a.handle(a.listAudit))
	mux.Handle("GET /audit/summary", a.handle(a.auditSummary))
	mux.Handle("/", a.handle(func(http.ResponseWriter, *http.Request) error {
		return problem.New(http.StatusNotFound, "not_found", "There is no such admin endpoint.")
	}))
	return mux
}

// handle lets handlers return their error, so none can forget to stop after
// writing one.
func (a *API) handle(h func(http.ResponseWriter, *http.Request) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			problem.WriteError(w, a.log, err)
		}
	})
}

// LocalOnly guards /cli/admin in local dev, where it has no login. A web page
// open in the owner's browser can send requests to 127.0.0.1, but it cannot
// hide its Origin on a write, and DNS rebinding shows up as a foreign Host.
func LocalOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if _, fromBrowser := r.Header["Origin"]; fromBrowser || !valeturl.IsLoopback(host) {
			problem.Write(w, problem.New(http.StatusForbidden, "local_only", "This API only answers valetctl on this machine."))
			return
		}
		next.ServeHTTP(w, r)
	})
}
