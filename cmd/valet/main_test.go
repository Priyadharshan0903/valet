package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
	"github.com/Priyadharshan0903/valet/internal/server"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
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
	for _, want := range server.Tables {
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
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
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
