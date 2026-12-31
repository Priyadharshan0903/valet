// Package server puts the parts of Valet together and serves its routes. The same
// handler runs as a local server and on Lambda.
package server

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/Priyadharshan0903/valet/internal/admin"
	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/awslambda"
	"github.com/Priyadharshan0903/valet/internal/catalog"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/login"
	"github.com/Priyadharshan0903/valet/internal/notify"
	"github.com/Priyadharshan0903/valet/internal/proxy"
	"github.com/Priyadharshan0903/valet/internal/ratelimit"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// Tables lists every table, so that dev can create the missing ones.
var Tables = []dynamo.Table{vault.SecretsTable, clients.Table, auth.AdminTable, auth.ReplayTable, auth.DenylistTable, audit.Table, ratelimit.Table, approval.Table}

// Options is what a Server is built from.
type Options struct {
	Config config.Config
	Log    *slog.Logger
	Keys   vault.KeyProvider
	DB     *dynamodb.Client // nil keeps everything in memory

	// Transport makes every call to a destination. nil uses the normal guarded
	// transport. Tests pass a guarded transport with a fake resolver.
	Transport *ssrf.Transport

	// ClientSecret returns the secret of the GitHub OAuth app. It is needed only
	// if Config.Login is set.
	ClientSecret func(context.Context) (string, error)

	// NtfyTopic returns the address that alerts go to. nil means no alerts.
	NtfyTopic func(context.Context) (string, error)

	// GitHub is replaced in tests. The zero value is github.com.
	GitHub login.GitHub
}

type Server struct {
	cfg       config.Config
	log       *slog.Logger
	transport *ssrf.Transport
	tokens    *auth.Tokens
	login     *login.Login // nil without a dashboard

	limits *ratelimit.Limiter

	Secrets *vault.Secrets
	Clients *clients.Registry
	Audit   *audit.Log

	Approvals *approval.Store // nil without a dashboard
	notify    *notify.Ntfy    // nil if the owner did not ask for alerts
}

func New(o Options) (*Server, error) {
	var store vault.SecretStore = vault.NewMemStore()
	if o.DB != nil {
		store = vault.NewDynamoStore(o.DB, vault.SecretsTable)
	}
	if o.Transport == nil {
		o.Transport = ssrf.New(ssrf.Config{Log: o.Log})
	}
	registry := clients.NewRegistry(table.New[clients.Client](o.DB, clients.Table), time.Now)
	replays := table.New[auth.JTI](o.DB, auth.ReplayTable)
	s := &Server{
		cfg:       o.Config,
		log:       o.Log,
		transport: o.Transport,
		tokens: auth.NewTokens(auth.TokensConfig{
			PublicURL: o.Config.PublicURL,
			Keys:      o.Keys,
			Clients:   registry,
			Admin:     table.New[auth.SealedKey](o.DB, auth.AdminTable),
			Replays:   replays,
			Denylist:  table.New[auth.JTI](o.DB, auth.DenylistTable),
			Log:       o.Log,
			Now:       time.Now,
		}),
		Secrets: vault.NewSecrets(o.Keys, store, time.Now),
		Clients: registry,
		Audit:   audit.New(o.DB, audit.Table, time.Now),
		limits:  ratelimit.New(table.New[ratelimit.Window](o.DB, ratelimit.Table), time.Now),
	}
	if l := o.Config.Login; l != nil {
		var err error
		s.login, err = login.New(login.Config{
			Domain:       l.Domain,
			Dashboard:    l.Dashboard,
			Callback:     l.Callback,
			ClientID:     l.GitHubClientID,
			OwnerID:      l.GitHubOwnerID,
			ClientSecret: o.ClientSecret,
			Sessions:     table.New[login.Session](o.DB, auth.AdminTable),
			UsedIDs:      replays,
			Records: login.Records{
				Passkeys:   table.New[login.PasskeyList](o.DB, auth.AdminTable),
				Challenges: table.New[login.Challenge](o.DB, auth.AdminTable),
				Codes:      table.New[login.EnrollCode](o.DB, auth.AdminTable),
			},
			Transport: o.Transport,
			Log:       o.Log,
			Now:       time.Now,
			GitHub:    cmp.Or(o.GitHub, login.RealGitHub),
		})
		if err != nil {
			return nil, err
		}
		s.Approvals = approval.New(table.New[approval.Approval](o.DB, approval.Table), table.New[approval.Open](o.DB, approval.Table), time.Now)
		if o.NtfyTopic != nil {
			s.notify = &notify.Ntfy{Topic: o.NtfyTopic, Dashboard: l.Dashboard, Transport: o.Transport}
		}
	}
	return s, nil
}

// Handler returns all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	api := admin.New(s.log, s.Secrets, s.Clients, s.Audit)
	if s.login != nil {
		dashboard := s.login.Handler(api.Dashboard(s.login.StepUp, s.Approvals))
		mux.Handle("/auth/", dashboard)
		mux.Handle("/admin/", dashboard)
	}
	if guard := s.adminGuard(); guard != nil {
		cli := http.NewServeMux()
		cli.Handle("/", api.Handler(admin.NoStepUp))
		if s.login != nil {
			cli.Handle("/passkeys", s.login.OwnerCLI())
			cli.Handle("/passkeys/", s.login.OwnerCLI())
		}
		mux.Handle("/cli/admin/", guard(http.StripPrefix("/cli/admin", cli)))
	}

	mux.Handle("POST /v1/token", s.tokens)
	mux.Handle("GET /v1/catalog", catalog.New(s.tokens, s.limits, s.Secrets, s.log))
	through := proxy.Config{
		Auth: s.tokens, Limits: s.limits, Secrets: vault.NewOpener(s.Secrets), Audit: s.Audit, Log: s.log, Transport: s.transport,
		Approvals: s.Approvals,
	}
	if s.notify != nil {
		through.Waiting = s.notify.Waiting
	}
	mux.Handle("POST /v1/proxy", proxy.New(through))
	if s.Approvals != nil {
		mux.Handle("GET /v1/approvals/{id}", &approval.Handler{Auth: s.tokens, Limits: s.limits, Store: s.Approvals, Log: s.log})
	}
	return mux
}

// adminGuard is what protects /cli/admin, which has no login of its own. nil
// means that nothing does, so the routes must not exist.
func (s *Server) adminGuard() func(http.Handler) http.Handler {
	switch {
	case !s.cfg.Local:
		return awslambda.RequireIAM
	case s.cfg.Env == config.EnvDev:
		return admin.LocalOnly
	}
	return nil
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
