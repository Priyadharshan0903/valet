package login

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

const (
	idleLimit     = time.Hour
	absoluteLimit = 12 * time.Hour
	seenEvery     = time.Minute // how often SeenAt is written
)

// Session is one signed-in browser, stored in valet_admin.
type Session struct {
	table.Row
	Key       string    `dynamodbav:"id"` // "session#" and the hash of the cookie, never the cookie itself
	GitHubID  int64     `dynamodbav:"github_id"`
	Login     string    `dynamodbav:"github_login"` // for display only
	CreatedAt time.Time `dynamodbav:"created_at"`
	SeenAt    time.Time `dynamodbav:"seen_at"`
	PasskeyAt time.Time `dynamodbav:"passkey_at"` // the last passkey check, zero if none
	ExpiresAt int64     `dynamodbav:"expires_at"` // the absolute limit
}

func sessionKey(cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return "session#" + hex.EncodeToString(sum[:])
}

// csrfToken is derived from the cookie, so it needs no storage. Nobody can
// compute the cookie from it.
func csrfToken(cookie string) string {
	mac := hmac.New(sha256.New, []byte(cookie))
	mac.Write([]byte("valet csrf"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// open makes a session and sets its cookie (D1).
func (l *Login) open(ctx context.Context, w http.ResponseWriter, user githubUser) error {
	raw := make([]byte, 32)
	rand.Read(raw)
	cookie, now := base64.RawURLEncoding.EncodeToString(raw), l.Now()
	err := l.Sessions.Put(ctx, Session{
		Key: sessionKey(cookie), GitHubID: user.ID, Login: user.Login,
		CreatedAt: now, SeenAt: now, ExpiresAt: now.Add(absoluteLimit).Unix(),
	})
	if err != nil {
		return err
	}
	http.SetCookie(w, l.cookie(sessionCookie, cookie, absoluteLimit, http.SameSiteStrictMode))
	return nil
}

// find returns the live session behind the cookie of r.
func (l *Login) find(r *http.Request) (Session, string, error) {
	refuse := problem.New(http.StatusUnauthorized, "login_required", "Sign in first.")
	cookies := r.CookiesNamed(l.cookieName(sessionCookie))
	if len(cookies) != 1 || cookies[0].Value == "" {
		return Session{}, "", refuse
	}
	cookie := cookies[0].Value
	s, err := l.Sessions.Get(r.Context(), sessionKey(cookie))
	if errors.Is(err, table.ErrNotFound) {
		return Session{}, "", refuse
	}
	if err != nil {
		return Session{}, "", err
	}
	now := l.Now()
	switch {
	case s.GitHubID != l.OwnerID, // the owner was changed in the settings
		now.Unix() >= s.ExpiresAt, now.Sub(s.CreatedAt) >= absoluteLimit, now.Sub(s.SeenAt) >= idleLimit:
		return Session{}, "", refuse
	}
	if now.Sub(s.SeenAt) >= seenEvery {
		if err := l.Sessions.Set(r.Context(), s.Key, "seen_at", now); err != nil {
			l.Log.Warn("could not update the session", "error", err)
		}
	}
	return s, cookie, nil
}

type contextKey struct{}

// current is the session of a request that passed owner.
type current struct {
	Session
	csrf string
}

func fromContext(ctx context.Context) current {
	c, _ := ctx.Value(contextKey{}).(current)
	return c
}

// owner lets a request through only with a live session. A call that changes
// something also needs the exact Origin and the CSRF token (D2). Reads need
// neither, because they change nothing (D3).
func (l *Login) owner(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, cookie, err := l.find(r)
		if err != nil {
			problem.WriteError(w, l.Log, err)
			return
		}
		csrf := csrfToken(cookie)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !l.fromDashboard(r) {
				problem.Write(w, wrongOrigin())
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(csrf)) != 1 {
				problem.Write(w, problem.New(http.StatusForbidden, "invalid_csrf_token", "The CSRF token is missing or wrong. Reload the page."))
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, current{s, csrf})))
	})
}

func (l *Login) session(w http.ResponseWriter, r *http.Request) {
	c := fromContext(r.Context())
	err := httpjson.Write(w, http.StatusOK, struct {
		Login string `json:"github_login"`
		ID    int64  `json:"github_id"`
		CSRF  string `json:"csrf_token"`
	}{c.Login, c.GitHubID, c.csrf})
	if err != nil {
		problem.WriteError(w, l.Log, err)
	}
}

func (l *Login) logout(w http.ResponseWriter, r *http.Request) {
	if err := l.Sessions.Delete(r.Context(), fromContext(r.Context()).Key); err != nil {
		problem.WriteError(w, l.Log, err)
		return
	}
	http.SetCookie(w, l.cookie(sessionCookie, "", -1, http.SameSiteStrictMode))
	w.WriteHeader(http.StatusNoContent)
}

const (
	sessionCookie = "valet_session"
	loginCookie   = "valet_login"
)

// cookieName adds the __Host- prefix on https. With it, a browser accepts the
// cookie only from this very host, not from another subdomain.
func (l *Login) cookieName(name string) string {
	if l.Callback.Scheme == "https" {
		return "__Host-" + name
	}
	return name // local dev
}

// cookie with a negative age deletes the one that the browser has.
func (l *Login) cookie(name, value string, age time.Duration, sameSite http.SameSite) *http.Cookie {
	seconds := int(age.Seconds())
	if age < 0 {
		seconds = -1
	}
	return &http.Cookie{
		Name: l.cookieName(name), Value: value, Path: "/", MaxAge: seconds,
		HttpOnly: true, Secure: l.Callback.Scheme == "https", SameSite: sameSite,
	}
}
