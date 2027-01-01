package main

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/Priyadharshan0903/valet/internal/admin"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

type app struct {
	cfg   config.Config
	log   *slog.Logger
	keys  vault.KeyProvider
	store vault.SecretStore
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	// /cli/admin has no login of its own yet. In AWS, API Gateway will check IAM
	// (phase 7), so until then it exists only on a dev machine.
	if a.cfg.Env == config.EnvDev && a.cfg.Local {
		api := admin.New(a.log, vault.NewSecrets(a.keys, a.store, time.Now))
		mux.Handle("/cli/admin/", admin.LocalOnly(http.StripPrefix("/cli/admin", api.Handler())))
	}
	return mux
}

func (a *app) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
