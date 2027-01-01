package main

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

// tables lists every table, so that dev can create the missing ones.
var tables = []dynamo.Table{vault.SecretsTable, clients.Table, auth.AdminTable, auth.ReplayTable, auth.DenylistTable}

// app holds the parts of Valet that the routes share.
type app struct {
	cfg       config.Config
	log       *slog.Logger
	secrets   *vault.Secrets
	clients   *clients.Registry
	tokens    *auth.Tokens
	transport *ssrf.Transport // makes every call to a destination
}

// newApp builds everything on DynamoDB, or in memory if db is nil.
func newApp(cfg config.Config, log *slog.Logger, keys vault.KeyProvider, db *dynamodb.Client) *app {
	var store vault.SecretStore = vault.NewMemStore()
	if db != nil {
		store = vault.NewDynamoStore(db, vault.SecretsTable)
	}
	registry := clients.NewRegistry(table.New[clients.Client](db, clients.Table), time.Now)
	return &app{
		cfg:     cfg,
		log:     log,
		secrets: vault.NewSecrets(keys, store, time.Now),
		clients: registry,
		tokens: auth.NewTokens(auth.TokensConfig{
			PublicURL: cfg.PublicURL,
			Keys:      keys,
			Clients:   registry,
			Admin:     table.New[auth.SealedKey](db, auth.AdminTable),
			Replays:   table.New[auth.JTI](db, auth.ReplayTable),
			Denylist:  table.New[auth.JTI](db, auth.DenylistTable),
			Log:       log,
			Now:       time.Now,
		}),
		transport: ssrf.New(ssrf.Config{Log: log}),
	}
}

// authenticator decides who may use /v1. Access tokens are bound to a key, but
// nothing checks that key until phase 5b, so they count only in dev.
func (a *app) authenticator() auth.Authenticator {
	if a.cfg.Env != config.EnvDev {
		return auth.DenyAll{}
	}
	allowed := auth.Any{a.tokens}
	if a.cfg.DevClientToken != "" {
		a.log.Warn("the dev client is on: its token may use every secret")
		allowed = append(allowed, auth.NewDevClient(a.cfg.DevClientToken))
	}
	return allowed
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	// /cli/admin has no login of its own yet. In AWS, API Gateway will check IAM
	// (phase 7), so until then it exists only on a dev machine.
	if a.cfg.Env == config.EnvDev && a.cfg.Local {
		api := admin.New(a.log, a.secrets, a.clients)
		mux.Handle("/cli/admin/", admin.LocalOnly(http.StripPrefix("/cli/admin", api.Handler())))
	}

	login := a.authenticator()
	mux.Handle("POST /v1/token", a.tokens)
	mux.Handle("GET /v1/catalog", catalog.New(login, a.secrets, a.log))
	mux.Handle("POST /v1/proxy", proxy.New(login, vault.NewOpener(a.secrets), a.transport, a.log))
	return mux
}

func (a *app) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
