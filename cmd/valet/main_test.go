package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testApp(t *testing.T, cfg config.Config) *app {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	cfg.PublicURL = &url.URL{Scheme: "http", Host: "127.0.0.1:8787"}
	return newApp(cfg, discardLogger(), keys, nil)
}

var localDev = config.Config{Env: config.EnvDev, Local: true}

func TestRoutes(t *testing.T) {
	h := testApp(t, localDev).routes()

	tests := []struct {
		method, path string
		wantStatus   int
		wantBody     string
	}{
		{http.MethodGet, "/healthz", http.StatusOK, `{"status":"ok"}`},
		{http.MethodHead, "/healthz", http.StatusOK, ""},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed, ""},
		{http.MethodGet, "/nope", http.StatusNotFound, ""},
		{http.MethodGet, "/v1/catalog", http.StatusUnauthorized, ""},
		{http.MethodPost, "/v1/proxy", http.StatusUnauthorized, ""}, // no dev client: nobody gets in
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

func TestAdminIsMountedOnlyInLocalDev(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.Config
		want int
	}{
		{"local dev", config.Config{Env: config.EnvDev, Local: true}, http.StatusOK},
		{"dev on Lambda", config.Config{Env: config.EnvDev}, http.StatusNotFound},
		{"prod", config.Config{Env: config.EnvProd, Local: true}, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/cli/admin/secrets", nil)
			r.Host = "127.0.0.1:8787"
			rec := httptest.NewRecorder()
			testApp(t, tt.cfg).routes().ServeHTTP(rec, r)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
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

func TestRunRefusesLambdaMode(t *testing.T) {
	err := run(context.Background(), config.Config{Env: config.EnvDev, KeyProvider: config.KeyProviderLocal}, discardLogger())
	if err == nil || !strings.Contains(err.Error(), "lambda mode") {
		t.Fatalf("err = %v, want it to refuse lambda mode", err)
	}
}

// Dev creates the tables itself, and doing it again on a restart is harmless.
func TestDevCreatesTheTables(t *testing.T) {
	db := dynamotest.Client(t)
	cfg := config.Config{Env: config.EnvDev, Store: config.StoreDynamoDB, DynamoDBEndpoint: os.Getenv(dynamotest.EndpointVar)}
	for range 2 {
		if _, err := newDynamoDB(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
	}
	out, err := db.ListTables(context.Background(), &dynamodb.ListTablesInput{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range tables {
		if !slices.Contains(out.TableNames, want.Name) {
			t.Errorf("table %s was not created", want.Name)
		}
	}
}

func TestServeAnswersAndShutsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	handler := testApp(t, localDev).routes()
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
