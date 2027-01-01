package logintest

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

const (
	ClientID     = "client-1"
	ClientSecret = "TESTONLY-client-secret"
	GitHubToken  = "gho_TESTONLY0000000000000000"

	Code = "good" // the only code that the fake GitHub gives out
)

// GitHub is a fake that checks what Valet sends as strictly as the real one.
type GitHub struct {
	UserID    int64
	Challenge string // from the last login that was started
	used      bool
}

// Reset lets Code be used again, as if it were a new one.
func (g *GitHub) Reset() { g.used = false }

func (g *GitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/authorize": // the owner agrees at once
		q := r.URL.Query()
		g.Challenge = q.Get("code_challenge")
		g.Reset()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {Code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	case "/token":
		w.Header().Set("Content-Type", "application/json")
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if r.FormValue("client_id") != ClientID || r.FormValue("client_secret") != ClientSecret || r.FormValue("code") != Code || g.used ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != g.Challenge {
			_, _ = io.WriteString(w, `{"error":"bad_verification_code","error_description":"TESTONLY-description"}`)
			return
		}
		g.used = true
		_, _ = io.WriteString(w, `{"access_token":"`+GitHubToken+`","token_type":"bearer","scope":""}`)
	case "/user":
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+GitHubToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"login":"Owner","id":%d,"name":"x"}`, g.UserID)
	default:
		http.NotFound(w, r)
	}
}
