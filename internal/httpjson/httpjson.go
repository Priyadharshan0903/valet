// Package httpjson reads and writes JSON bodies with the same strict rules on
// every endpoint.
package httpjson

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

// Decode reads one JSON value of at most limit bytes into v. Unknown fields,
// duplicate fields and trailing data are refused. The raw body is zeroed,
// because it can hold a secret value.
func Decode(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	defer clear(raw)
	if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
		return problem.New(http.StatusRequestEntityTooLarge, "body_too_large", fmt.Sprintf("The body must be at most %d bytes.", limit))
	}
	if err != nil {
		return problem.New(http.StatusBadRequest, "invalid_body", "The body could not be read.")
	}
	// The decoder's own error can quote the input, so it is never passed on.
	if err := json.Unmarshal(raw, v, json.RejectUnknownMembers(true)); err != nil {
		return problem.New(http.StatusBadRequest, "invalid_body", "The body is not valid JSON for this endpoint, or it has an unknown field.")
	}
	return nil
}

// NoContent is the answer to a change that has nothing to say.
func NoContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// Write sends v as JSON. Nothing Valet returns may be cached.
func Write(w http.ResponseWriter, status int, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
	return nil
}
