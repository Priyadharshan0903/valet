// Package problem writes errors as application/problem+json (RFC 9457) with a
// stable code that callers can match on.
package problem

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"maps"
	"net/http"
)

const ContentType = "application/problem+json"

// Problem is an error that is safe to show to the caller. Detail must never
// hold a secret value.
type Problem struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitzero"`

	Header http.Header `json:"-"` // extra response headers, usually nil
}

func (p *Problem) Error() string { return p.Code + ": " + p.Detail }

func New(status int, code, detail string) *Problem {
	return &Problem{Status: status, Code: code, Title: http.StatusText(status), Detail: detail}
}

// Write sends p.
func Write(w http.ResponseWriter, p *Problem) {
	maps.Copy(w.Header(), p.Header)
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.Status)
	_ = json.MarshalWrite(w, p)
}

// From returns err if it is a Problem, and a plain 500 for any other error, so
// that internal details never reach the caller.
func From(err error) *Problem {
	if p, ok := errors.AsType[*Problem](err); ok {
		return p
	}
	return New(http.StatusInternalServerError, "internal", "Something went wrong. See the Valet logs.")
}

// WriteError sends From(err) and logs the reason behind a 500.
func WriteError(w http.ResponseWriter, log *slog.Logger, err error) {
	if _, ok := errors.AsType[*Problem](err); !ok {
		log.Error("request failed", "error", err)
	}
	Write(w, From(err))
}

// HandlerFunc serves a request and returns any error for Handler to write.
type HandlerFunc func(http.ResponseWriter, *http.Request) error

// Handler serves h and writes any error it returns.
func Handler(log *slog.Logger, h HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			WriteError(w, log, err)
		}
	})
}
