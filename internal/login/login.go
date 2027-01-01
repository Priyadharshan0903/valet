// Package login lets the owner, and nobody else, use the dashboard. It signs them
// in with GitHub and guards /admin with a session cookie, a CSRF token and an
// exact Origin.
package login

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/oauth2"

	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

// Config lists what a Login needs. All fields are required.
type Config struct {
	Domain    string   // what the dashboard and Valet share, such as example.com
	Dashboard *url.URL // where the dashboard is served, such as https://app.example.com
	Callback  *url.URL // Valet's own callback, as registered at GitHub
	ClientID  string
	OwnerID   int64 // numeric, because a GitHub user name can change hands (D5)

	// ClientSecret is called at the first login, not at startup.
	ClientSecret func(context.Context) (string, error)

	Sessions  *table.Table[Session]
	Records   Records
	UsedIDs   *table.Table[auth.JTI] // login attempts, challenges and codes count once
	Transport http.RoundTripper      // for the calls to GitHub
	Log       *slog.Logger
	Now       func() time.Time

	// GitHub can be replaced by a fake one in tests.
	GitHub GitHub
}

// GitHub holds the addresses that are used.
type GitHub struct{ AuthURL, TokenURL, UserURL string }

// RealGitHub is github.com.
var RealGitHub = GitHub{
	AuthURL:  "https://github.com/login/oauth/authorize",
	TokenURL: "https://github.com/login/oauth/access_token",
	UserURL:  "https://api.github.com/user",
}

type Login struct {
	Config
	oauth    oauth2.Config
	webauthn *webauthn.WebAuthn
	origin   string
}

func New(c Config) (*Login, error) {
	origin := c.Dashboard.Scheme + "://" + c.Dashboard.Host
	wa, err := webauthn.New(&webauthn.Config{
		RPID: c.Domain, RPDisplayName: "Valet", RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired, // a fingerprint, a face or a PIN
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	return &Login{
		Config:   c,
		webauthn: wa,
		origin:   origin,
		oauth: oauth2.Config{
			ClientID: c.ClientID, RedirectURL: c.Callback.String(), // no scopes: the public profile is enough
			Endpoint: oauth2.Endpoint{AuthURL: c.GitHub.AuthURL, TokenURL: c.GitHub.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
		},
	}, nil
}

// Handler serves /auth, and api under /admin. It checks the caller before api
// sees a request. api must refuse the calls that need a passkey by itself.
func (l *Login) Handler(api http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/github/login", l.start)
	mux.HandleFunc("GET "+config.CallbackPath, l.finish)
	mux.Handle("POST /auth/logout", l.cors(l.owner(http.HandlerFunc(l.logout))))
	mux.Handle("GET /admin/session", l.cors(l.owner(http.HandlerFunc(l.session))))
	l.passkeyRoutes(mux)
	mux.Handle("/admin/", l.cors(l.owner(http.StripPrefix("/admin", api))))
	mux.Handle("OPTIONS /auth/logout", l.cors(nil))
	return mux
}

// cors lets the dashboard, and no other origin, read the answers.
func (l *Login) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		fromDashboard := l.fromDashboard(r)
		if fromDashboard {
			h.Set("Access-Control-Allow-Origin", l.origin)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Method != http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		if !fromDashboard {
			problem.Write(w, wrongOrigin())
			return
		}
		h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
		h.Set("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token")
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
	})
}

// fromDashboard needs exactly one Origin header with exactly the right value.
func (l *Login) fromDashboard(r *http.Request) bool {
	o := r.Header.Values("Origin")
	return len(o) == 1 && o[0] == l.origin
}

func wrongOrigin() *problem.Problem {
	return problem.New(http.StatusForbidden, "wrong_origin", "This API only answers the dashboard.")
}
