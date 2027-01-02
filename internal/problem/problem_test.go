package problem

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteError(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
	}{
		{
			"problem", New(http.StatusForbidden, "host_not_allowed", "no"),
			http.StatusForbidden, `{"status":403,"code":"host_not_allowed","title":"Forbidden","detail":"no"}`,
		},
		{
			"wrapped problem", fmt.Errorf("x: %w", New(http.StatusNotFound, "secret_not_found", "")),
			http.StatusNotFound, `{"status":404,"code":"secret_not_found","title":"Not Found"}`,
		},
		{
			"internal errors are hidden", errors.New("table arn:aws:dynamodb:TESTONLY"),
			http.StatusInternalServerError, `"code":"internal"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			WriteError(rec, slog.New(slog.NewTextHandler(io.Discard, nil)), tt.err)
			body := rec.Body.String()
			if rec.Code != tt.wantStatus || !strings.Contains(body, tt.wantBody) || strings.Contains(body, "TESTONLY") {
				t.Fatalf("got %d %s", rec.Code, body)
			}
			if ct := rec.Header().Get("Content-Type"); ct != ContentType {
				t.Fatalf("Content-Type = %q", ct)
			}
		})
	}
}

func TestHandler(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	h := Handler(log, func(w http.ResponseWriter, r *http.Request) error {
		if r.Method != http.MethodGet {
			return New(http.StatusMethodNotAllowed, "method_not_allowed", "")
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("GET got %d %s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed || !strings.Contains(rec.Body.String(), `"code":"method_not_allowed"`) {
		t.Fatalf("POST got %d %s", rec.Code, rec.Body)
	}
}

// The reason behind a 500 goes to the log, never to the caller.
func TestHandlerLogsServerErrors(t *testing.T) {
	var logs strings.Builder
	h := Handler(slog.New(slog.NewTextHandler(&logs, nil)), func(http.ResponseWriter, *http.Request) error {
		return errors.New("the table is down")
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "the table is down") {
		t.Errorf("got %d %s, want a plain 500", rec.Code, rec.Body)
	}
	if !strings.Contains(logs.String(), "the table is down") {
		t.Errorf("the reason is not in the log: %q", logs.String())
	}
}
