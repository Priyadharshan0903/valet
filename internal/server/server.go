// Package server puts the parts of Valet together and serves its routes. The same
// handler runs as a local server and on Lambda.
package server

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/Priyadharshan0903/valet/internal/admin"
	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/catalog"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/proxy"
	"github.com/Priyadharshan0903/valet/internal/ratelimit"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// Tables lists every table, so that dev can create the missing ones.
var Tables = []dynamo.Table{vault.SecretsTable, clients.Table, auth.AdminTable, auth.ReplayTable, auth.DenylistTable, audit.Table, ratelimit.Table}

// Options is what a Server is built from.
type Options struct {
	Config config.Config
	Log    *slog.Logger
	Keys   vault.KeyProvider
	DB     *dynamodb.Client // nil keeps everything in memory

	// Transport makes every call to a destination. nil uses the normal guarded
	// transport. Tests pass a guarded transport with a fake resolver.
	Transport *ssrf.Transport
}

type Server struct {
	cfg       config.Config
	log       *slog.Logger
	transport *ssrf.Transport
	tokens    *auth.Tokens

	limits *ratelimit.Limiter

	Secrets *vault.Secrets
	Clients *clients.Registry
	Audit   *audit.Log
}

func New(o Options) *Server {
	var store vault.SecretStore = vault.NewMemStore()
	if o.DB != nil {
		store = vault.NewDynamoStore(o.DB, vault.SecretsTable)
	}
	if o.Transport == nil {
		o.Transport = ssrf.New(ssrf.Config{Log: o.Log})
	}
	registry := clients.NewRegistry(table.New[clients.Client](o.DB, clients.Table), time.Now)
	return &Server{
		cfg:       o.Config,
		log:       o.Log,
		transport: o.Transport,
		tokens: auth.NewTokens(auth.TokensConfig{
			PublicURL: o.Config.PublicURL,
			Keys:      o.Keys,
			Clients:   registry,
			Admin:     table.New[auth.SealedKey](o.DB, auth.AdminTable),
			Replays:   table.New[auth.JTI](o.DB, auth.ReplayTable),
			Denylist:  table.New[auth.JTI](o.DB, auth.DenylistTable),
			Log:       o.Log,
			Now:       time.Now,
		}),
		Secrets: vault.NewSecrets(o.Keys, store, time.Now),
		Clients: registry,
		Audit:   audit.New(o.DB, audit.Table, time.Now),
		limits:  ratelimit.New(table.New[ratelimit.Window](o.DB, ratelimit.Table), time.Now),
	}
}

// Handler returns all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	// /cli/admin has no login of its own yet. In AWS, API Gateway will check IAM
	// (phase 7), so until then it exists only on a dev machine.
	if s.cfg.Env == config.EnvDev && s.cfg.Local {
		api := admin.New(s.log, s.Secrets, s.Clients, s.Audit)
		mux.Handle("/cli/admin/", admin.LocalOnly(http.StripPrefix("/cli/admin", api.Handler())))
	}

	mux.Handle("POST /v1/token", s.tokens)
	mux.Handle("GET /v1/catalog", catalog.New(s.tokens, s.limits, s.Secrets, s.log))
	mux.Handle("POST /v1/proxy", proxy.New(proxy.Config{
		Auth: s.tokens, Limits: s.limits, Secrets: vault.NewOpener(s.Secrets), Audit: s.Audit, Log: s.log, Transport: s.transport,
	}))
	return mux
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
