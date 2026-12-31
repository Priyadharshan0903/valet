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

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/dynamo"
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

	keys, err := newKeyProvider(ctx, cfg, logger)
	if err != nil {
		return err
	}
	store, err := newStore(ctx, cfg)
	if err != nil {
		return err
	}
	a := &app{cfg: cfg, log: logger, keys: keys, store: store, auth: newAuthenticator(cfg, logger), transport: newTransport()}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	return serve(ctx, ln, a.routes(), logger)
}

func newKeyProvider(ctx context.Context, cfg config.Config, logger *slog.Logger) (vault.KeyProvider, error) {
	switch cfg.KeyProvider {
	case config.KeyProviderLocal:
		if cfg.LocalMasterKey == nil {
			logger.Warn("using an ephemeral local master key: sealed secrets are lost on restart")
			return vault.NewEphemeralLocalKeyProvider()
		}
		defer vault.Zero(cfg.LocalMasterKey)
		return vault.NewLocalKeyProvider(cfg.LocalMasterKey)
	case config.KeyProviderKMS:
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("load AWS config: %w", err)
		}
		return vault.NewKMSKeyProvider(kms.NewFromConfig(awsCfg), cfg.KMSKeyID)
	default:
		return nil, fmt.Errorf("unknown key provider %q", cfg.KeyProvider)
	}
}

// newAuthenticator refuses every client unless the temporary dev client is on.
func newAuthenticator(cfg config.Config, logger *slog.Logger) auth.Authenticator {
	if cfg.DevClientToken == "" {
		return auth.DenyAll{}
	}
	logger.Warn("the dev client is on: its token may use every secret")
	return auth.NewDevClient(cfg.DevClientToken)
}

// newTransport has no SSRF guard yet, which is one more reason why Valet only
// listens on loopback. Phase 3 replaces it.
func newTransport() http.RoundTripper {
	return &http.Transport{
		Proxy:                 nil, // F5: never use HTTPS_PROXY from the environment
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

func newStore(ctx context.Context, cfg config.Config) (vault.SecretStore, error) {
	switch cfg.Store {
	case config.StoreMemory:
		return vault.NewMemStore(), nil
	case config.StoreDynamoDB:
		if cfg.Env == config.EnvDev {
			db := dynamo.NewLocal(cfg.DynamoDBEndpoint)
			if err := dynamo.EnsureTables(ctx, db, vault.SecretsTable); err != nil {
				return nil, fmt.Errorf("%w (is DynamoDB Local running? try make db-up)", err)
			}
			return vault.NewDynamoStore(db, vault.SecretsTable), nil
		}
		db, err := dynamo.New(ctx)
		if err != nil {
			return nil, err
		}
		return vault.NewDynamoStore(db, vault.SecretsTable), nil
	default:
		return nil, fmt.Errorf("unknown store %q", cfg.Store)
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
