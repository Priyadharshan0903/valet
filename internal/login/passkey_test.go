package login

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/login/logintest"
	"github.com/Priyadharshan0903/valet/internal/table"
)

func newKey(t *testing.T) *logintest.Key { return logintest.NewKey(t, "example.com", dashboard) }

// session is a signed-in browser of the owner.
type session struct {
	*fixture
	csrf string
}

func (s session) post(path string, body any) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.change("POST", path, body)
}

func (s session) change(method, path string, body any) *httptest.ResponseRecorder {
	s.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.Header.Set("Origin", dashboard)
	r.Header.Set("X-CSRF-Token", s.csrf)
	for _, c := range s.cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, r)
	return rec
}

func (s session) want(rec *httptest.ResponseRecorder, status int, code string) {
	s.t.Helper()
	if rec.Code != status || !strings.Contains(rec.Body.String(), code) {
		s.t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body, status, code)
	}
}

// code runs valetctl admin passkey-enroll.
func (s session) code() string {
	s.t.Helper()
	rec := httptest.NewRecorder()
	s.login.OwnerCLI().ServeHTTP(rec, httptest.NewRequest("POST", "/passkeys/code", nil))
	var out struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out, json.RejectUnknownMembers(false)); err != nil || rec.Code != http.StatusOK || len(out.Code) < 26 {
		s.t.Fatalf("code: %d %s", rec.Code, rec.Body)
	}
	return out.Code
}

func (s session) options(path string, body any) []byte {
	s.t.Helper()
	rec := s.post(path, body)
	if rec.Code != http.StatusOK {
		s.t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
	return rec.Body.Bytes()
}

type m = map[string]any

func (s session) enroll(k *logintest.Key, code string) {
	s.t.Helper()
	rec := s.post("/admin/passkeys", m{"name": "laptop", "credential": k.Create(s.t, s.options("/admin/passkeys/options", m{"code": code}))})
	if rec.Code != http.StatusCreated {
		s.t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
}

func (s session) check(k *logintest.Key) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.post("/admin/passkeys/check", m{"credential": k.Get(s.t, s.options("/admin/passkeys/check/options", nil))})
}

// fresh asks the gate that the admin API uses.
func (s session) fresh() bool {
	s.t.Helper()
	ok := false
	s.login.Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { ok = s.login.StepUp(r) == nil })).
		ServeHTTP(httptest.NewRecorder(), s.request("GET", "/admin/anything"))
	return ok
}

func (s session) request(method, path string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	for _, c := range s.cookies {
		r.AddCookie(c)
	}
	return r
}

func newSession(t *testing.T) session {
	f := newFixture(t)
	return session{f, f.signIn()}
}

// another returns a second signed-in browser at the same Valet.
func (s session) another() session {
	s.t.Helper()
	mine := s.cookies
	s.cookies = map[string]*http.Cookie{}
	s.github.Reset()
	csrf := s.signIn()
	other := *s.fixture // shares Valet, but has cookies of its own
	s.cookies = mine
	return session{&other, csrf}
}

func TestPasskeyCheckOpensTheGateForFiveMinutes(t *testing.T) {
	s, k := newSession(t), newKey(t)
	s.enroll(k, s.code())
	if s.fresh() {
		t.Error("adding a passkey counted as a check")
	}
	if rec := s.check(k); rec.Code != http.StatusNoContent {
		t.Fatalf("check: %d %s", rec.Code, rec.Body)
	}
	if !s.fresh() {
		t.Fatal("the gate is closed right after a check")
	}
	if s.another().fresh() {
		t.Error("the check counts for another session")
	}
	s.now = s.now.Add(freshFor - time.Second)
	if !s.fresh() {
		t.Error("the gate closed too early")
	}
	s.now = s.now.Add(time.Second)
	if s.fresh() {
		t.Error("the gate is still open after five minutes")
	}

	rec := s.do("GET", "/admin/passkeys")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"laptop"`) || strings.Contains(rec.Body.String(), "publicKey") {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestChecksThatAreRefused(t *testing.T) {
	s, k := newSession(t), newKey(t)
	s.enroll(k, s.code())
	options := func() []byte { return s.options("/admin/passkeys/check/options", nil) }
	send := func(credential jsontext.Value) *httptest.ResponseRecorder {
		return s.post("/admin/passkeys/check", m{"credential": credential})
	}
	with := func(change func(*logintest.Key)) jsontext.Value {
		k.Count += 10
		other := *k
		change(&other)
		return other.Get(t, options())
	}

	s.want(send(with(func(k *logintest.Key) { k.Origin = "https://evil.example" })), 403, "passkey_refused")
	s.want(send(with(func(k *logintest.Key) { k.Origin = "https://blog.example.com" })), 403, "passkey_refused")
	s.want(send(with(func(k *logintest.Key) { k.RPID = "evil.example" })), 403, "passkey_refused")
	s.want(send(with(func(k *logintest.Key) { k.Verified = false })), 403, "passkey_refused")
	s.want(send(with(func(k *logintest.Key) { k.Private = newKey(t).Private })), 403, "passkey_refused")
	s.want(send(with(func(k *logintest.Key) { k.ID = []byte("unknown") })), 403, "passkey_refused")
	s.want(send(with(func(k *logintest.Key) { k.Count = 0 })), 403, "passkey_refused") // the counter of a copy
	s.want(send(jsontext.Value(`{}`)), 403, "passkey_refused")

	made := []byte(`{"challenge":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `","userVerification":"required"}`)
	s.want(send(k.Get(t, made)), 403, "invalid_challenge")

	old := k.Get(t, options())
	s.now = s.now.Add(challengeTime)
	s.want(send(old), 403, "invalid_challenge")

	stolen := k.Get(t, options())
	if rec := s.another().post("/admin/passkeys/check", m{"credential": stolen}); rec.Code != http.StatusForbidden {
		t.Errorf("a challenge of another session: %d %s", rec.Code, rec.Body)
	}
	s.want(send(k.Get(t, s.options("/admin/passkeys/check/options", nil))), 204, "")

	// A passkey prompt for adding is not one for checking, and nothing works twice.
	twice := k.Get(t, options())
	s.want(send(twice), 204, "")
	s.want(send(twice), 403, "invalid_challenge")
	s.want(send(k.Get(t, s.options("/admin/passkeys/options", m{}))), 403, "invalid_challenge")
}

// A stolen session alone cannot add a passkey, neither the first nor another.
func TestAddingAPasskeyNeedsProof(t *testing.T) {
	s, k := newSession(t), newKey(t)
	for _, code := range []string{"", "WRONG"} {
		s.want(s.post("/admin/passkeys/options", m{"code": code}), 403, "enroll_code_required")
	}
	s.want(s.post("/admin/passkeys/check/options", nil), 409, "no_passkey")

	expired := s.code()
	s.now = s.now.Add(enrollTime)
	s.want(s.post("/admin/passkeys/options", m{"code": expired}), 403, "enroll_code_required")

	// Two browsers start with the same code. Only one of them gets a passkey.
	code, thief := s.code(), s.another()
	mine, theirs := s.options("/admin/passkeys/options", m{"code": strings.ToLower(code)}), thief.options("/admin/passkeys/options", m{"code": code})
	s.want(s.post("/admin/passkeys", m{"name": "laptop", "credential": k.Create(t, mine)}), 201, "laptop")
	if rec := thief.post("/admin/passkeys", m{"name": "thief", "credential": newKey(t).Create(t, theirs)}); rec.Code != http.StatusForbidden {
		t.Errorf("a second passkey with the same code: %d %s", rec.Code, rec.Body)
	}

	// From now on, only a passkey opens the way for another one.
	rec := httptest.NewRecorder()
	s.login.OwnerCLI().ServeHTTP(rec, httptest.NewRequest("POST", "/passkeys/code", nil))
	s.want(rec, 409, "passkey_exists")
	s.want(s.post("/admin/passkeys/options", m{"code": code}), 403, "passkey_required")
	s.want(s.check(k), 204, "")
	second := newKey(t)
	s.enroll(second, "")
	s.want(s.check(second), 204, "")

	// The wrong origin is refused here too.
	bad := newKey(t)
	bad.Origin = "https://evil.example"
	s.want(s.post("/admin/passkeys", m{"name": "x", "credential": bad.Create(t, s.options("/admin/passkeys/options", m{}))}), 403, "passkey_refused")
}

func TestReset(t *testing.T) {
	s, k := newSession(t), newKey(t)
	s.enroll(k, s.code())
	rec := httptest.NewRecorder()
	s.login.OwnerCLI().ServeHTTP(rec, httptest.NewRequest("DELETE", "/passkeys", nil))
	s.want(rec, 204, "")
	s.want(s.post("/admin/passkeys/check/options", nil), 409, "no_passkey")
	s.enroll(k, s.code())
}

// reset runs valetctl admin passkey-reset.
func (s session) reset() {
	s.t.Helper()
	rec := httptest.NewRecorder()
	s.login.OwnerCLI().ServeHTTP(rec, httptest.NewRequest("DELETE", "/passkeys", nil))
	s.want(rec, 204, "")
}

// A check that began before a reset must not write its passkey back later.
func TestResetKeepsOldPasskeysOut(t *testing.T) {
	s, lost := newSession(t), newKey(t)
	s.enroll(lost, s.code())
	old, _, err := s.login.loadPasskeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.reset()
	s.enroll(newKey(t), s.code())
	if err := s.login.Records.Passkeys.Put(t.Context(), old); !errors.Is(err, table.ErrConflict) {
		t.Errorf("the old list could be saved: %v", err)
	}
}

func TestEnrollCodeWorksOnceAndForTenMinutes(t *testing.T) {
	s := newSession(t)
	code := s.code()
	s.enroll(newKey(t), code)
	s.reset()
	s.now = s.now.Add(enrollTime - time.Minute)
	s.want(s.post("/admin/passkeys/options", m{"code": code}), 403, "enroll_code_required")

	code = s.code()
	s.now = s.now.Add(enrollTime - time.Minute)
	prompt := s.options("/admin/passkeys/options", m{"code": code})
	s.now = s.now.Add(time.Minute)
	s.want(s.post("/admin/passkeys", m{"name": "late", "credential": newKey(t).Create(t, prompt)}), 403, "invalid_challenge")
}

func TestPasskeyLimitAndName(t *testing.T) {
	s, k := newSession(t), newKey(t)
	s.enroll(k, s.code())
	s.want(s.check(k), 204, "")
	for range maxPasskeys - 2 {
		s.enroll(newKey(t), "")
	}
	// Two prompts are open when there is room for one more passkey.
	first, second := s.options("/admin/passkeys/options", m{}), s.options("/admin/passkeys/options", m{})
	name := strings.Repeat("\u754c", 60)
	s.want(s.post("/admin/passkeys", m{"name": name + "x", "credential": m{}}), 400, "invalid_name")
	s.want(s.post("/admin/passkeys", m{"name": name, "credential": newKey(t).Create(t, first)}), 201, name)
	s.want(s.post("/admin/passkeys", m{"name": "one too many", "credential": newKey(t).Create(t, second)}), 409, "too_many_passkeys")
}

// A prompt that began with a passkey check must not add the first passkey after a
// reset. That needs a code.
func TestResetEndsOpenPrompts(t *testing.T) {
	s, k := newSession(t), newKey(t)
	s.enroll(k, s.code())
	s.want(s.check(k), 204, "")
	open := s.options("/admin/passkeys/options", m{})
	s.login.OwnerCLI().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("DELETE", "/passkeys", nil))
	s.want(s.post("/admin/passkeys", m{"name": "thief", "credential": newKey(t).Create(t, open)}), 403, "enroll_code_required")
}

// The commands of valetctl must not exist under /admin.
func TestEnrollCodeIsNotForTheDashboard(t *testing.T) {
	s := newSession(t)
	s.post("/admin/passkeys/code", nil)
	s.change("DELETE", "/admin/passkeys", nil)
	for _, hit := range s.apiHits { // they fall through to the admin API, which has no such route
		if hit != "POST /passkeys/code" && hit != "DELETE /passkeys" {
			t.Errorf("unexpected call %s", hit)
		}
	}
	if codes, _ := s.login.Records.Codes.Scan(t.Context()); len(codes) != 0 {
		t.Error("the dashboard made an enrolment code")
	}
}
