// Package server puts the parts of Valet together and serves its routes. The same
// handler runs as a local server and on Lambda.
package server

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/Priyadharshan0903/valet/internal/admin"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/catalog"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/proxy"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// Tables lists every table, so that dev can create the missing ones.
var Tables = []dynamo.Table{vault.SecretsTable, clients.Table, auth.AdminTable, auth.ReplayTable, auth.DenylistTable}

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

	Secrets *vault.Secrets
	Clients *clients.Registry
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
	}
}

// authenticator decides who may use /v1. Access tokens are bound to a key, but
// nothing checks that key until phase 5b, so they count only in dev.
func (s *Server) authenticator() auth.Authenticator {
	if s.cfg.Env != config.EnvDev {
		return auth.DenyAll{}
	}
	allowed := auth.Any{s.tokens}
	if s.cfg.DevClientToken != "" {
		s.log.Warn("the dev client is on: its token may use every secret")
		allowed = append(allowed, auth.NewDevClient(s.cfg.DevClientToken))
	}
	return allowed
}

// Handler returns all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	// /cli/admin has no login of its own yet. In AWS, API Gateway will check IAM
	// (phase 7), so until then it exists only on a dev machine.
	if s.cfg.Env == config.EnvDev && s.cfg.Local {
		api := admin.New(s.log, s.Secrets, s.Clients)
		mux.Handle("/cli/admin/", admin.LocalOnly(http.StripPrefix("/cli/admin", api.Handler())))
	}

	login := s.authenticator()
	mux.Handle("POST /v1/token", s.tokens)
	mux.Handle("GET /v1/catalog", catalog.New(login, s.Secrets, s.log))
	mux.Handle("POST /v1/proxy", proxy.New(login, vault.NewOpener(s.Secrets), s.transport, s.log))
	return mux
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
