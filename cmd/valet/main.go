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

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/Priyadharshan0903/valet/internal/awslambda"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/server"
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
	keys, err := newKeyProvider(ctx, cfg, logger)
	if err != nil {
		return err
	}
	db, err := newDynamoDB(ctx, cfg)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Options{Config: cfg, Log: logger, Keys: keys, DB: db, ClientSecret: clientSecret(cfg.Login), NtfyTopic: ntfyTopic(cfg)})
	if err != nil {
		return err
	}
	if !cfg.Local {
		awslambda.Start(srv.Handler(), logger) // does not return
		return nil
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	return serve(ctx, ln, srv.Handler(), logger)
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

// clientSecret returns the secret of the GitHub OAuth app.
func clientSecret(l *config.Login) func(context.Context) (string, error) {
	if l == nil {
		return nil
	}
	return parameter(l.ClientSecret, l.ClientSecretParam)
}

func ntfyTopic(cfg config.Config) func(context.Context) (string, error) {
	if cfg.NtfyURL == "" && cfg.NtfyURLParam == "" {
		return nil
	}
	return parameter(cfg.NtfyURL, cfg.NtfyURLParam)
}

// parameter returns value, or else reads name from Parameter Store. It reads it
// each time, because a kept copy would go on after the owner changed it. Logins and
// alerts are rare.
func parameter(value, name string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if value != "" {
			return value, nil
		}
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return "", fmt.Errorf("load AWS config: %w", err)
		}
		out, err := ssm.NewFromConfig(awsCfg).GetParameter(ctx, &ssm.GetParameterInput{Name: &name, WithDecryption: aws.Bool(true)})
		if err != nil {
			return "", fmt.Errorf("read %s from Parameter Store: %w", name, err)
		}
		return strings.TrimSpace(aws.ToString(out.Parameter.Value)), nil
	}
}

// newDynamoDB returns nil for the memory store.
func newDynamoDB(ctx context.Context, cfg config.Config) (*dynamodb.Client, error) {
	switch {
	case cfg.Store == config.StoreMemory:
		return nil, nil
	case cfg.Store != config.StoreDynamoDB:
		return nil, fmt.Errorf("unknown store %q", cfg.Store)
	case cfg.Env != config.EnvDev:
		return dynamo.New(ctx)
	}
	db := dynamo.NewLocal(cfg.DynamoDBEndpoint)
	if err := dynamo.EnsureTables(ctx, db, server.Tables...); err != nil {
		return nil, fmt.Errorf("%w (is DynamoDB Local running? try make db-up)", err)
	}
	return db, nil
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
