package login

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/ssrf/ssrftest"
	"github.com/Priyadharshan0903/valet/internal/table"
)

const (
	ownerID   = 4242
	dashboard = "https://app.example.com"
	appSecret = "TESTONLY-client-secret"
	ghToken   = "gho_TESTONLY0000000000000000"
)

// fixture is a Login with a fake GitHub, and a browser that keeps its cookies.
type fixture struct {
	t       *testing.T
	login   *Login
	h       http.Handler
	now     time.Time
	logs    *bytes.Buffer
	cookies map[string]*http.Cookie
	apiHits []string

	// What the fake GitHub knows.
	userID    int64
	challenge string
	usedCodes map[string]bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Now(), logs: new(bytes.Buffer), cookies: map[string]*http.Cookie{}, userID: ownerID, usedCodes: map[string]bool{}}
	github := httptest.NewTLSServer(http.HandlerFunc(f.github))
	t.Cleanup(github.Close)
	log := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	app, _ := url.Parse(dashboard)
	callback, _ := url.Parse("https://api.example.com/auth/github/callback")
	f.login = New(Config{
		Dashboard: app, Callback: callback, ClientID: "client-1", OwnerID: ownerID,
		ClientSecret: func(context.Context) (string, error) { return appSecret, nil },
		Sessions:     table.New[Session](nil, auth.AdminTable), UsedState: table.New[auth.JTI](nil, auth.ReplayTable),
		Transport: ssrftest.Transport(github, log), Log: log, Now: func() time.Time { return f.now },
		GitHub: GitHub{AuthURL: "https://example.com/authorize", TokenURL: "https://example.com/token", UserURL: "https://example.com/user"},
	})
	f.h = f.login.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.apiHits = append(f.apiHits, r.Method+" "+r.URL.Path)
	}))
	return f
}

// github checks what Valet sends as strictly as the real one.
func (f *fixture) github(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/token":
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		code := r.FormValue("code")
		if r.FormValue("client_id") != "client-1" || r.FormValue("client_secret") != appSecret || code != "good" || f.usedCodes[code] ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			_, _ = io.WriteString(w, `{"error":"bad_verification_code","error_description":"TESTONLY-description"}`)
			return
		}
		f.usedCodes[code] = true
		_, _ = io.WriteString(w, `{"access_token":"`+ghToken+`","token_type":"bearer","scope":""}`)
	case "/user":
		if r.Header.Get("Authorization") != "Bearer "+ghToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"login":"Owner","id":%d,"name":"x"}`, f.userID)
	}
}

func (f *fixture) do(method, target string, header ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	for _, c := range f.cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(f.cookies, c.Name)
		} else {
			f.cookies[c.Name] = c
		}
	}
	return rec
}

// begin starts a login and returns the state that GitHub would send back.
func (f *fixture) begin() string {
	f.t.Helper()
	rec := f.do("GET", "/auth/github/login")
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusFound || u.Host != "example.com" || u.Path != "/authorize" {
		f.t.Fatalf("login answered %d %s", rec.Code, rec.Header().Get("Location"))
	}
	q := u.Query()
	if q.Get("client_id") != "client-1" || q.Get("redirect_uri") != "https://api.example.com/auth/github/callback" || q.Get("code_challenge_method") != "S256" || q.Has("scope") {
		f.t.Fatalf("the request to GitHub is %v", q)
	}
	f.challenge = q.Get("code_challenge")
	return q.Get("state")
}

func (f *fixture) callback(query string) string {
	f.t.Helper()
	rec := f.do("GET", "/auth/github/callback?"+query)
	if rec.Code != http.StatusFound || rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("Cache-Control") != "no-store" {
		f.t.Fatalf("callback answered %d %v", rec.Code, rec.Header())
	}
	return rec.Header().Get("Location")
}

// signIn logs the owner in and returns the CSRF token.
func (f *fixture) signIn() string {
	f.t.Helper()
	if to := f.callback("code=good&state=" + f.begin()); to != dashboard+"/" {
		f.t.Fatalf("signed in to %q", to)
	}
	rec := f.do("GET", "/admin/session", "Origin", dashboard)
	var s struct {
		Login string `json:"github_login"`
		ID    int64  `json:"github_id"`
		CSRF  string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || rec.Code != http.StatusOK || s.Login != "Owner" || s.ID != ownerID || s.CSRF == "" {
		f.t.Fatalf("session = %d %s", rec.Code, rec.Body)
	}
	return s.CSRF
}

func TestOwnerSignsIn(t *testing.T) {
	f := newFixture(t)
	csrf := f.signIn()

	c := f.cookies["__Host-valet_session"]
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge != int(absoluteLimit.Seconds()) {
		t.Fatalf("session cookie = %+v", c)
	}
	if len(f.cookies) != 1 {
		t.Errorf("the login cookie is still there: %v", f.cookies)
	}
	// Only a hash is stored.
	all, err := f.login.Sessions.Scan(context.Background())
	if err != nil || len(all) != 1 || strings.Contains(fmt.Sprintf("%+v", all[0]), c.Value) {
		t.Errorf("stored sessions = %+v, %v", all, err)
	}
	if rec := f.do("GET", "/admin/secrets"); rec.Code != http.StatusOK || len(f.apiHits) != 1 || f.apiHits[0] != "GET /secrets" {
		t.Errorf("a read answered %d, the API saw %v", rec.Code, f.apiHits)
	}
	for _, secret := range []string{appSecret, ghToken, c.Value, csrf, "good"} {
		if strings.Contains(f.logs.String(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

func TestLoginCookieIsLaxAndShort(t *testing.T) {
	f := newFixture(t)
	f.begin()
	c := f.cookies["__Host-valet_login"]
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 300 {
		t.Errorf("login cookie = %+v", c)
	}
}

func TestRefusedLogins(t *testing.T) {
	const good = "code=good&state="
	for name, tt := range map[string]struct {
		run  func(f *fixture) string
		want string
	}{
		"another GitHub user": {func(f *fixture) string { f.userID = 1; return f.callback(good + f.begin()) }, loginNotAllowed},
		"wrong state":         {func(f *fixture) string { f.begin(); return f.callback(good + "x") }, loginExpired},
		"no state":            {func(f *fixture) string { f.begin(); return f.callback("code=good") }, loginExpired},
		"no cookie":           {func(f *fixture) string { s := f.begin(); clear(f.cookies); return f.callback(good + s) }, loginExpired},
		"state of another browser": {func(f *fixture) string {
			other := f.begin()
			f.begin()
			return f.callback(good + other)
		}, loginExpired},
		"reused state": {func(f *fixture) string {
			state := f.begin()
			cookie := f.cookies["__Host-valet_login"]
			f.callback("code=bad&state=" + state)
			f.cookies[cookie.Name] = cookie
			return f.callback(good + state)
		}, loginExpired},
		"wrong code":        {func(f *fixture) string { return f.callback("code=TESTONLY-code&state=" + f.begin()) }, loginFailed},
		"stolen code":       {func(f *fixture) string { s := f.begin(); f.challenge = "of another login"; return f.callback(good + s) }, loginFailed},
		"cancelled":         {func(f *fixture) string { return f.callback("error=access_denied&state=" + f.begin()) }, loginCancelled},
		"no secret for app": {func(f *fixture) string { f.login.ClientSecret = noSecret; return f.callback(good + f.begin()) }, loginFailed},
	} {
		f := newFixture(t)
		if to := tt.run(f); to != dashboard+"/?login="+tt.want {
			t.Errorf("%s: sent to %q, want reason %s", name, to, tt.want)
		}
		if _, ok := f.cookies["__Host-valet_session"]; ok {
			t.Errorf("%s: a session was opened", name)
		}
		if strings.Contains(f.logs.String(), "TESTONLY") {
			t.Errorf("%s: log = %s", name, f.logs)
		}
	}
}

func noSecret(context.Context) (string, error) { return "", errors.New("the parameter does not exist") }

func TestSessionsExpire(t *testing.T) {
	status := func(f *fixture) int { return f.do("GET", "/admin/secrets").Code }

	f := newFixture(t)
	f.signIn()
	f.now = f.now.Add(idleLimit)
	if got := status(f); got != http.StatusUnauthorized {
		t.Errorf("idle for an hour: status %d", got)
	}

	f = newFixture(t)
	f.signIn()
	for start := f.now; f.now.Sub(start) < absoluteLimit-30*time.Minute; {
		f.now = f.now.Add(30 * time.Minute)
		if got := status(f); got != http.StatusOK {
			t.Fatalf("in use for %v: status %d", f.now.Sub(start), got)
		}
	}
	f.now = f.now.Add(30 * time.Minute)
	if got := status(f); got != http.StatusUnauthorized {
		t.Errorf("after 12 hours: status %d", got)
	}

	f = newFixture(t)
	f.signIn()
	f.login.OwnerID = 7
	if got := status(f); got != http.StatusUnauthorized {
		t.Errorf("after a change of owner: status %d", got)
	}
}

func TestNoSessionNoAccess(t *testing.T) {
	f := newFixture(t)
	for _, value := range []string{"", "wrong"} {
		if value != "" {
			f.cookies["x"] = &http.Cookie{Name: "__Host-valet_session", Value: value}
		}
		for _, req := range []string{"GET /admin/session", "GET /admin/secrets", "PUT /admin/secrets/A", "POST /auth/logout"} {
			method, path, _ := strings.Cut(req, " ")
			if rec := f.do(method, path, "Origin", dashboard); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "login_required") {
				t.Errorf("%s with cookie %q: %d %s", req, value, rec.Code, rec.Body)
			}
		}
	}
	if len(f.apiHits) != 0 {
		t.Errorf("the API was reached: %v", f.apiHits)
	}
}

// D2: a change needs the exact Origin and the CSRF token of this session.
func TestChangesNeedOriginAndToken(t *testing.T) {
	f := newFixture(t)
	other := f.signIn()
	clear(f.cookies)
	f.usedCodes = map[string]bool{}
	csrf := f.signIn()
	if csrf == other {
		t.Fatal("two sessions share a CSRF token")
	}
	for name, header := range map[string][]string{
		"no Origin":         {"X-CSRF-Token", csrf},
		"another Origin":    {"Origin", "https://evil.example", "X-CSRF-Token", csrf},
		"a sibling":         {"Origin", "https://blog.example.com", "X-CSRF-Token", csrf},
		"a longer Origin":   {"Origin", dashboard + ".evil.example", "X-CSRF-Token", csrf},
		"http":              {"Origin", "http://app.example.com", "X-CSRF-Token", csrf},
		"null":              {"Origin", "null", "X-CSRF-Token", csrf},
		"two Origins":       {"Origin", dashboard, "Origin", "https://evil.example", "X-CSRF-Token", csrf},
		"no token":          {"Origin", dashboard},
		"wrong token":       {"Origin", dashboard, "X-CSRF-Token", "x"},
		"another session's": {"Origin", dashboard, "X-CSRF-Token", other},
	} {
		for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			if rec := f.do(method, "/admin/clients/x/revoke", header...); rec.Code != http.StatusForbidden {
				t.Errorf("%s, %s: status %d, want 403", name, method, rec.Code)
			}
		}
		if rec := f.do("POST", "/auth/logout", header...); rec.Code != http.StatusForbidden {
			t.Errorf("%s, logout: status %d, want 403", name, rec.Code)
		}
	}
	if len(f.apiHits) != 0 {
		t.Fatalf("the API was reached: %v", f.apiHits)
	}
	if rec := f.do("POST", "/admin/clients/x/revoke", "Origin", dashboard, "X-CSRF-Token", csrf); rec.Code != http.StatusOK || len(f.apiHits) != 1 {
		t.Errorf("a good change answered %d", rec.Code)
	}
}

func TestLogoutEndsTheSessionOnTheServer(t *testing.T) {
	f := newFixture(t)
	csrf := f.signIn()
	cookie := f.cookies["__Host-valet_session"]
	if rec := f.do("POST", "/auth/logout", "Origin", dashboard, "X-CSRF-Token", csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
	if len(f.cookies) != 0 {
		t.Error("the browser still has the cookie")
	}
	f.cookies[cookie.Name] = cookie // a stolen copy
	if rec := f.do("GET", "/admin/secrets"); rec.Code != http.StatusUnauthorized {
		t.Errorf("the old cookie still works: %d", rec.Code)
	}
}

func TestCORS(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/admin/secrets/A", "/auth/logout"} {
		rec := f.do("OPTIONS", path, "Origin", dashboard, "Access-Control-Request-Method", "PUT")
		h := rec.Header()
		if rec.Code != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != dashboard || h.Get("Access-Control-Allow-Credentials") != "true" ||
			!strings.Contains(h.Get("Access-Control-Allow-Headers"), "X-CSRF-Token") || h.Get("Vary") != "Origin" {
			t.Errorf("%s: %d %v", path, rec.Code, h)
		}
		rec = f.do("OPTIONS", path, "Origin", "https://evil.example")
		if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s from another origin: %d %v", path, rec.Code, rec.Header())
		}
	}
	// A refusal must be readable by the dashboard, and only by it.
	if h := f.do("GET", "/admin/session", "Origin", dashboard).Header(); h.Get("Access-Control-Allow-Origin") != dashboard {
		t.Errorf("a 401 for the dashboard: %v", h)
	}
	if h := f.do("GET", "/admin/session", "Origin", "https://evil.example").Header(); h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("a 401 for another origin: %v", h)
	}
}
