package main

import (
	"log/slog"
	"net/http"

	"github.com/Priyadharshan0903/valet/internal/vault"
)

type app struct {
	log   *slog.Logger
	keys  vault.KeyProvider
	store vault.SecretStore
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	return mux
}

func (a *app) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}
