// Package admin holds the owner's API: secrets, clients, the audit log and
// approvals. The same handlers serve valetctl under /cli/admin and the
// dashboard under /admin. The caller of Handler must put the right login check in
// front of it.
package admin

import (
	"log/slog"
	"net"
	"net/http"

	"github.com/Priyadharshan0903/valet/internal/approval"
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

	approvals *approval.Store // only in the dashboard's copy
}

func New(log *slog.Logger, secrets *vault.Secrets, clients *clients.Registry, audit *audit.Log) *API {
	return &API{log: log, secrets: secrets, clients: clients, audit: audit}
}

// StepUp returns nil if the caller may make a change that needs a passkey.
type StepUp func(*http.Request) error

// NoStepUp is for valetctl, whose caller has already proved to be the owner: with
// an AWS identity, or by being on the same machine.
func NoStepUp(*http.Request) error { return nil }

// Handler serves paths such as /secrets. Mount it with http.StripPrefix. stepUp
// runs before the routes marked [passkey] in PLAN.md section 6.2 do anything.
func (a *API) Handler(stepUp StepUp) http.Handler { return a.routes(stepUp) }

// Dashboard serves the same paths and approvals too. Approving takes a passkey
// (H2), which only the dashboard can check, so valetctl cannot do it: an agent on
// the owner's machine could run valetctl.
func (a *API) Dashboard(stepUp StepUp, approvals *approval.Store) http.Handler {
	with := *a
	with.approvals = approvals
	mux := with.routes(stepUp)
	mux.Handle("GET /approvals", with.handle(with.listApprovals))
	mux.Handle("POST /approvals/{id}/approve", with.passkey(stepUp, with.decide(true)))
	mux.Handle("POST /approvals/{id}/deny", with.handle(with.decide(false)))
	return mux
}

// passkey runs h only after stepUp has agreed.
func (a *API) passkey(stepUp StepUp, h handler) http.Handler {
	return a.handle(func(w http.ResponseWriter, r *http.Request) error {
		if err := stepUp(r); err != nil {
			return err
		}
		return h(w, r)
	})
}

func (a *API) routes(stepUp StepUp) *http.ServeMux {
	passkey := func(h handler) http.Handler { return a.passkey(stepUp, h) }
	mux := http.NewServeMux()
	mux.Handle("GET /secrets", a.handle(a.listSecrets))
	mux.Handle("PUT /secrets/{name}", passkey(a.putSecret))
	mux.Handle("PATCH /secrets/{name}/policy", passkey(a.setPolicy))
	mux.Handle("DELETE /secrets/{name}", passkey(a.deleteSecret))
	mux.Handle("GET /clients", a.handle(a.listClients))
	mux.Handle("POST /clients", passkey(a.createClient))
	mux.Handle("PATCH /clients/{id}/scope", a.handle(func(w http.ResponseWriter, r *http.Request) error {
		return a.setClientScope(w, r, stepUp)
	}))
	// No passkey on purpose: cutting a client off must be one click.
	mux.Handle("POST /clients/{id}/revoke", a.handle(a.revokeClient))
	mux.Handle("GET /audit", a.handle(a.listAudit))
	mux.Handle("GET /audit/summary", a.handle(a.auditSummary))
	mux.Handle("/", a.handle(func(http.ResponseWriter, *http.Request) error {
		return problem.New(http.StatusNotFound, "not_found", "There is no such admin endpoint.")
	}))
	return mux
}

type handler func(http.ResponseWriter, *http.Request) error

// handle lets handlers return their error, so none can forget to stop after
// writing one.
func (a *API) handle(h handler) http.Handler {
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
