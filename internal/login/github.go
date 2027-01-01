package login

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/Priyadharshan0903/valet/internal/auth"
)

// loginTime is how long the owner may take at GitHub. A used state is remembered
// for just as long.
const loginTime = 5 * time.Minute

// start sends the browser to GitHub. The state and the PKCE verifier travel in a
// cookie of their own. It is Lax, because a Strict cookie is not sent when GitHub
// sends the browser back.
func (l *Login) start(w http.ResponseWriter, r *http.Request) {
	state, verifier := rand.Text(), oauth2.GenerateVerifier()
	http.SetCookie(w, l.cookie(loginCookie, state+"."+verifier, loginTime, http.SameSiteLaxMode))
	redirect(w, r, l.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)))
}

// The reasons that the dashboard can show. They say nothing about the cause that
// an attacker could use.
const (
	loginCancelled  = "cancelled"
	loginExpired    = "expired"
	loginNotAllowed = "not_allowed"
	loginFailed     = "failed"
)

// finish is the callback. It ends on the dashboard, signed in or with a reason.
func (l *Login) finish(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, l.cookie(loginCookie, "", -1, http.SameSiteLaxMode))
	user, reason := l.verify(r)
	if reason == "" {
		if err := l.open(r.Context(), w, user); err != nil {
			l.Log.Error("could not store the session", "error", err)
			reason = loginFailed
		}
	}
	target := *l.Dashboard
	target.Path = "/"
	if reason != "" {
		target.RawQuery = url.Values{"login": {reason}}.Encode()
	} else {
		l.Log.Info("the owner signed in", "github_id", user.ID)
	}
	redirect(w, r, target.String())
}

// verify checks the answer from GitHub and finds out who signed in.
func (l *Login) verify(r *http.Request) (githubUser, string) {
	q := r.URL.Query()
	cookie, err := r.Cookie(l.cookieName(loginCookie))
	if err != nil {
		return githubUser{}, loginExpired
	}
	state, verifier, _ := strings.Cut(cookie.Value, ".")
	if state == "" || verifier == "" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		l.Log.Warn("a login came back with the wrong state")
		return githubUser{}, loginExpired
	}
	if q.Get("error") != "" {
		return githubUser{}, loginCancelled
	}
	switch err := auth.UseOnce(r.Context(), l.UsedState, "oauth|"+state, l.Now()); {
	case errors.Is(err, auth.ErrReplay):
		l.Log.Warn("a login came back twice")
		return githubUser{}, loginExpired
	case err != nil:
		l.Log.Error("could not check the login state", "error", err)
		return githubUser{}, loginFailed
	}

	user, err := l.identify(r.Context(), q.Get("code"), verifier)
	if err != nil {
		l.Log.Error("the login at GitHub failed", "error", err)
		return githubUser{}, loginFailed
	}
	if user.ID == 0 || user.ID != l.OwnerID { // D5
		l.Log.Warn("someone other than the owner tried to sign in", "github_id", user.ID)
		return githubUser{}, loginNotAllowed
	}
	return user, ""
}

type githubUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// identify swaps the code for a GitHub token, reads the user with it and forgets
// it. Its errors never quote an answer from GitHub, which could hold the token.
func (l *Login) identify(ctx context.Context, code, verifier string) (githubUser, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := &http.Client{Transport: l.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	conf := l.oauth
	var err error
	if conf.ClientSecret, err = l.ClientSecret(ctx); err != nil {
		return githubUser{}, err
	}
	token, err := conf.Exchange(context.WithValue(ctx, oauth2.HTTPClient, client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		if re, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
			return githubUser{}, fmt.Errorf("login: GitHub refused the code (%s)", re.ErrorCode)
		}
		return githubUser{}, errors.New("login: could not exchange the code")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.GitHub.UserURL, nil)
	if err != nil {
		return githubUser{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "valet")
	resp, err := client.Do(req)
	if err != nil {
		return githubUser{}, errors.New("login: could not read the GitHub user")
	}
	defer resp.Body.Close()
	var user githubUser
	if resp.StatusCode != http.StatusOK {
		return githubUser{}, fmt.Errorf("login: GitHub answered %d for the user", resp.StatusCode)
	}
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, 1<<20), &user); err != nil {
		return githubUser{}, errors.New("login: could not read the GitHub user")
	}
	return user, nil
}

// redirect keeps the address, which can hold a code, out of caches and of the
// Referer header.
func redirect(w http.ResponseWriter, r *http.Request, target string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, target, http.StatusFound)
}
