// Command valet is the Valet credential broker.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

func main() {
	logger := newLogger(os.Stderr)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("valet stopped", "error", err)
		os.Exit(1)
	}
}

// newLogger writes JSON logs and redacts attributes named like a secret (S5).
func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{ReplaceAttr: redact}))
}

func redact(_ []string, a slog.Attr) slog.Attr {
	k := strings.ToLower(a.Key)
	for _, s := range []string{"secret", "token", "key", "authorization"} {
		if strings.Contains(k, s) {
			return slog.String(a.Key, "[REDACTED]")
		}
	}
	return a
}

func run(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	if !cfg.Local {
		return errors.New("lambda mode is not available yet (phase 7): set VALET_LOCAL=1")
	}

	keys, err := newKeyProvider(cfg, logger)
	if err != nil {
		return err
	}

	a := &app{
		log:   logger,
		keys:  keys,
		store: vault.NewMemStore(),
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	return serve(ctx, ln, a.routes(), logger)
}

func newKeyProvider(cfg config.Config, logger *slog.Logger) (vault.KeyProvider, error) {
	switch cfg.KeyProvider {
	case config.KeyProviderLocal:
		if cfg.LocalMasterKey == nil {
			logger.Warn("using an ephemeral local master key: sealed secrets are lost on restart")
			return vault.NewEphemeralLocalKeyProvider()
		}
		defer vault.Zero(cfg.LocalMasterKey)
		return vault.NewLocalKeyProvider(cfg.LocalMasterKey)
	case config.KeyProviderKMS:
		return nil, errors.New("the KMS key provider is not available yet (phase 1): set VALET_KEY_PROVIDER=local")
	default:
		return nil, fmt.Errorf("unknown key provider %q", cfg.KeyProvider)
	}
}

func serve(ctx context.Context, ln net.Listener, h http.Handler, logger *slog.Logger) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	errc := make(chan error, 1)
	go func() {
		logger.Info("valet listening", "addr", ln.Addr().String())
		errc <- srv.Serve(ln)
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	logger.Info("valet stopped cleanly")
	return nil
}
