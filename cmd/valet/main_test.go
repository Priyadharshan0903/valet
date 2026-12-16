package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testApp(t *testing.T) *app {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	return &app{log: discardLogger(), keys: keys, store: vault.NewMemStore()}
}

func TestRoutes(t *testing.T) {
	h := testApp(t).routes()

	tests := []struct {
		method, path string
		wantStatus   int
		wantBody     string
	}{
		{http.MethodGet, "/healthz", http.StatusOK, `{"status":"ok"}`},
		{http.MethodHead, "/healthz", http.StatusOK, ""},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed, ""},
		{http.MethodGet, "/nope", http.StatusNotFound, ""},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantBody != "" {
				if got := strings.TrimSpace(rec.Body.String()); got != tt.wantBody {
					t.Fatalf("body = %q, want %q", got, tt.wantBody)
				}
				if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
					t.Fatalf("Content-Type = %q", ct)
				}
			}
		})
	}
}

func TestLoggerRedactsSecrets(t *testing.T) {
	var buf strings.Builder
	newLogger(&buf).Info("test",
		"Authorization", "Bearer ghp_TESTONLY000000000000000000000000000",
		"api_token", "tok-TESTONLY",
		"SECRET_VALUE", "sv-TESTONLY",
		"masterKey", "mk-TESTONLY",
		"addr", "127.0.0.1:8787",
	)
	out := buf.String()
	if strings.Contains(out, "TESTONLY") {
		t.Fatalf("log leaked a secret: %s", out)
	}
	if !strings.Contains(out, `"addr":"127.0.0.1:8787"`) {
		t.Fatalf("ordinary field missing: %s", out)
	}
}

func TestRunRefusesUnwiredModes(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.Config
		wantErr string
	}{
		{"lambda mode", config.Config{Env: config.EnvDev, KeyProvider: config.KeyProviderLocal}, "lambda mode"},
		{"kms provider", config.Config{Env: config.EnvDev, Local: true, KeyProvider: config.KeyProviderKMS, Addr: "127.0.0.1:0"}, "KMS key provider"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(context.Background(), tt.cfg, discardLogger())
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestServeAnswersAndShutsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	handler := testApp(t).routes()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, handler, discardLogger()) }()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v, want nil on shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop after the context was cancelled")
	}
}
