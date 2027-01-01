package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	jsonv1 "encoding/json" // go-webauthn's types are written for it
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

const (
	freshFor      = 5 * time.Minute  // D4: how long one passkey check counts
	challengeTime = 2 * time.Minute  // to answer the browser's prompt
	enrollTime    = 10 * time.Minute // to use the code from valetctl

	maxPasskeyBody = 64 << 10
	maxPasskeys    = 10
)

// Records holds the owner's passkeys, open challenges and enrolment codes. They
// live in valet_admin, next to the sessions.
type Records struct {
	Passkeys   *table.Table[PasskeyList]
	Challenges *table.Table[Challenge]
	Codes      *table.Table[EnrollCode]
}

// PasskeyList is a single record, so that a change to it is atomic.
type PasskeyList struct {
	table.Row
	Key  string    `dynamodbav:"id"` // always passkeysKey
	List []Passkey `dynamodbav:"passkeys"`
}

const passkeysKey = "passkeys"

var errTooMany = problem.New(http.StatusConflict, "too_many_passkeys", "There are 10 passkeys already.")

// Passkey is public data: the private key never leaves the owner's device.
type Passkey struct {
	ID         string    `dynamodbav:"id"`
	Name       string    `dynamodbav:"name"`
	CreatedAt  time.Time `dynamodbav:"created_at"`
	LastUsedAt time.Time `dynamodbav:"last_used_at"`
	Credential []byte    `dynamodbav:"credential"` // a webauthn.Credential as JSON
}

// Challenge is one started registration or check.
type Challenge struct {
	table.Row
	Key       string `dynamodbav:"id"` // "challenge#" and the challenge
	Session   string `dynamodbav:"session"`
	Kind      string `dynamodbav:"kind"`
	Code      string `dynamodbav:"code"` // key of the enrolment code, for the first passkey
	Data      []byte `dynamodbav:"data"` // a webauthn.SessionData as JSON
	ExpiresAt int64  `dynamodbav:"expires_at"`
}

const (
	kindRegister = "register"
	kindCheck    = "check"
)

// EnrollCode allows the first passkey. Only its hash is stored.
type EnrollCode struct {
	table.Row
	Key       string `dynamodbav:"id"`
	ExpiresAt int64  `dynamodbav:"expires_at"`
}

func codeKey(code string) string {
	sum := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	return "enroll#" + hex.EncodeToString(sum[:])
}

// StepUp returns nil if this session passed a passkey check in the last five
// minutes (D4).
func (l *Login) StepUp(r *http.Request) error {
	at := fromContext(r.Context()).PasskeyAt
	if age := l.Now().Sub(at); at.IsZero() || age < 0 || age >= freshFor {
		return problem.New(http.StatusForbidden, "passkey_required", "This change needs a passkey check from the last 5 minutes.")
	}
	return nil
}

func (l *Login) passkeyRoutes(mux *http.ServeMux) {
	for pattern, h := range map[string]handler{
		"GET /admin/passkeys":                l.listPasskeys,
		"POST /admin/passkeys/options":       l.startRegistration,
		"POST /admin/passkeys":               l.finishRegistration,
		"POST /admin/passkeys/check/options": l.startCheck,
		"POST /admin/passkeys/check":         l.finishCheck,
	} {
		mux.Handle(pattern, l.cors(l.owner(l.handle(h))))
	}
}

// OwnerCLI serves the passkey commands of valetctl. It must never be reachable
// with a dashboard session: a stolen one could then enrol a passkey of its own.
func (l *Login) OwnerCLI() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /passkeys/code", l.handle(l.newCode))
	mux.Handle("DELETE /passkeys", l.handle(l.reset))
	return mux
}

type handler func(http.ResponseWriter, *http.Request) error

func (l *Login) handle(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			problem.WriteError(w, l.Log, err)
		}
	})
}

// passkeyUser is the webauthn.User. There is only one.
type passkeyUser struct {
	id    int64
	login string
	keys  []webauthn.Credential
}

func (o passkeyUser) WebAuthnID() []byte {
	sum := sha256.Sum256(fmt.Appendf(nil, "valet owner %d", o.id))
	return sum[:]
}
func (o passkeyUser) WebAuthnName() string                       { return o.login }
func (o passkeyUser) WebAuthnDisplayName() string                { return o.login }
func (o passkeyUser) WebAuthnCredentials() []webauthn.Credential { return o.keys }

func (l *Login) loadPasskeys(ctx context.Context) (PasskeyList, []webauthn.Credential, error) {
	rec, err := l.Records.Passkeys.Get(ctx, passkeysKey)
	if errors.Is(err, table.ErrNotFound) {
		return PasskeyList{Key: passkeysKey}, nil, nil
	}
	if err != nil {
		return PasskeyList{}, nil, err
	}
	creds := make([]webauthn.Credential, len(rec.List))
	for i, p := range rec.List {
		if err := jsonv1.Unmarshal(p.Credential, &creds[i]); err != nil {
			return PasskeyList{}, nil, fmt.Errorf("login: decode passkey %s: %w", p.ID, err)
		}
	}
	return rec, creds, nil
}

func (l *Login) listPasskeys(w http.ResponseWriter, r *http.Request) error {
	rec, _, err := l.loadPasskeys(r.Context())
	if err != nil {
		return err
	}
	type item struct {
		ID         string     `json:"id"`
		Name       string     `json:"name"`
		CreatedAt  time.Time  `json:"created_at"`
		LastUsedAt *time.Time `json:"last_used_at"`
	}
	out := make([]item, len(rec.List))
	for i, p := range rec.List {
		out[i] = item{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt}
		if !p.LastUsedAt.IsZero() {
			out[i].LastUsedAt = &p.LastUsedAt
		}
	}
	return httpjson.Write(w, http.StatusOK, out)
}

// startRegistration begins adding a passkey. The first one needs a code from
// valetctl, because anyone with a stolen session could ask for it. Every other
// one needs a check with a passkey that is already there.
func (l *Login) startRegistration(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := httpjson.Decode(w, r, maxPasskeyBody, &in); err != nil {
		return err
	}
	rec, creds, err := l.loadPasskeys(r.Context())
	if err != nil {
		return err
	}
	code := ""
	until := l.Now().Add(challengeTime).Unix()
	if len(creds) == 0 {
		c, err := l.checkCode(r.Context(), in.Code)
		if err != nil {
			return err
		}
		code, until = c.Key, min(until, c.ExpiresAt) // the prompt must not outlive the code
	} else if err := l.StepUp(r); err != nil {
		return err
	}
	if len(rec.List) >= maxPasskeys {
		return errTooMany
	}

	s := fromContext(r.Context())
	exclude := make([]protocol.CredentialDescriptor, len(creds))
	for i := range creds {
		exclude[i] = creds[i].Descriptor()
	}
	options, data, err := l.webauthn.BeginRegistration(passkeyUser{s.GitHubID, s.Login, creds}, webauthn.WithExclusions(exclude))
	if err != nil {
		return fmt.Errorf("login: start the registration: %w", err)
	}
	return l.answerWithChallenge(w, r, Challenge{Kind: kindRegister, Code: code, ExpiresAt: until}, options.Response, data)
}

func (l *Login) checkCode(ctx context.Context, code string) (EnrollCode, error) {
	wrong := problem.New(http.StatusForbidden, "enroll_code_required",
		"The first passkey needs a new code. Run valetctl admin passkey-enroll.")
	if code == "" {
		return EnrollCode{}, wrong
	}
	c, err := l.Records.Codes.Get(ctx, codeKey(code))
	if errors.Is(err, table.ErrNotFound) {
		return EnrollCode{}, wrong
	}
	if err != nil {
		return EnrollCode{}, err
	}
	if l.Now().Unix() >= c.ExpiresAt {
		return EnrollCode{}, wrong
	}
	return c, nil
}

func (l *Login) finishRegistration(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name       string         `json:"name"`
		Credential jsontext.Value `json:"credential"`
	}
	if err := httpjson.Decode(w, r, maxPasskeyBody, &in); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 60 || strings.ContainsFunc(name, func(c rune) bool { return c < ' ' }) {
		return problem.New(http.StatusBadRequest, "invalid_name", "A passkey name has 1 to 60 characters.")
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		return l.refused(err)
	}
	ch, data, err := l.takeChallenge(r, kindRegister, parsed.Response.CollectedClientData.Challenge)
	if err != nil {
		return err
	}

	// The state may have changed since the start, so it is checked again.
	ctx := r.Context()
	rec, creds, err := l.loadPasskeys(ctx)
	if err != nil {
		return err
	}
	if len(creds) == 0 {
		if ch.Code == "" {
			return problem.New(http.StatusForbidden, "enroll_code_required", "The first passkey needs a code from valetctl admin passkey-enroll.")
		}
	} else if err := l.StepUp(r); err != nil {
		return err
	}

	if len(rec.List) >= maxPasskeys {
		return errTooMany
	}

	s := fromContext(ctx)
	cred, err := l.webauthn.CreateCredential(passkeyUser{s.GitHubID, s.Login, creds}, data, parsed)
	if err != nil {
		return l.refused(err)
	}
	if ch.Code != "" { // last, so that a cancelled prompt does not use the code up
		if err := l.useOnce(ctx, ch.Code); err != nil {
			return err
		}
		// A used ID is remembered for less time than a code is valid. So without
		// this, a used code would work again after passkey-reset.
		if err := l.Records.Codes.Delete(ctx, ch.Code); err != nil {
			return err
		}
	}
	raw, err := jsonv1.Marshal(cred)
	if err != nil {
		return err
	}
	rec.List = append(rec.List, Passkey{ID: base64.RawURLEncoding.EncodeToString(cred.ID), Name: name, CreatedAt: l.Now(), Credential: raw})
	if err := l.Records.Passkeys.Put(ctx, rec); errors.Is(err, table.ErrConflict) {
		return problem.New(http.StatusConflict, "conflict", "Another passkey was added at the same moment. Try again.")
	} else if err != nil {
		return err
	}
	l.Log.Info("a passkey was added", "name", name)
	return httpjson.Write(w, http.StatusCreated, struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		CreatedAt time.Time `json:"created_at"`
	}{rec.List[len(rec.List)-1].ID, name, rec.List[len(rec.List)-1].CreatedAt})
}

func (l *Login) startCheck(w http.ResponseWriter, r *http.Request) error {
	_, creds, err := l.loadPasskeys(r.Context())
	if err != nil {
		return err
	}
	if len(creds) == 0 {
		return problem.New(http.StatusConflict, "no_passkey", "There is no passkey yet. Run valetctl admin passkey-enroll and add one.")
	}
	s := fromContext(r.Context())
	options, data, err := l.webauthn.BeginLogin(passkeyUser{s.GitHubID, s.Login, creds}, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return fmt.Errorf("login: start the passkey check: %w", err)
	}
	return l.answerWithChallenge(w, r, Challenge{Kind: kindCheck, ExpiresAt: l.Now().Add(challengeTime).Unix()}, options.Response, data)
}

func (l *Login) finishCheck(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Credential jsontext.Value `json:"credential"`
	}
	if err := httpjson.Decode(w, r, maxPasskeyBody, &in); err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		return l.refused(err)
	}
	_, data, err := l.takeChallenge(r, kindCheck, parsed.Response.CollectedClientData.Challenge)
	if err != nil {
		return err
	}
	ctx := r.Context()
	rec, creds, err := l.loadPasskeys(ctx)
	if err != nil {
		return err
	}
	s := fromContext(ctx)
	cred, err := l.webauthn.ValidateLogin(passkeyUser{s.GitHubID, s.Login, creds}, data, parsed)
	if err != nil {
		return l.refused(err)
	}
	if cred.Authenticator.CloneWarning {
		return l.refused(errors.New("the signature counter went backwards, so the passkey may have been copied"))
	}

	raw, err := jsonv1.Marshal(cred)
	if err != nil {
		return err
	}
	id := base64.RawURLEncoding.EncodeToString(cred.ID)
	for i := range rec.List {
		if rec.List[i].ID == id {
			rec.List[i].Credential, rec.List[i].LastUsedAt = raw, l.Now()
		}
	}
	if err := l.Records.Passkeys.Put(ctx, rec); errors.Is(err, table.ErrConflict) {
		return problem.New(http.StatusConflict, "conflict", "The passkeys were changed at the same moment. Try again.")
	} else if err != nil {
		return err
	}
	if err := l.Sessions.Set(ctx, s.Key, "passkey_at", l.Now()); err != nil {
		return err
	}
	httpjson.NoContent(w)
	return nil
}

// answerWithChallenge stores what finish needs and sends the options to the
// browser. The challenge belongs to this session only.
func (l *Login) answerWithChallenge(w http.ResponseWriter, r *http.Request, ch Challenge, options any, data *webauthn.SessionData) error {
	raw, err := jsonv1.Marshal(data)
	if err != nil {
		return err
	}
	ch.Key, ch.Session, ch.Data = "challenge#"+data.Challenge, fromContext(r.Context()).Key, raw
	if err := l.Records.Challenges.Put(r.Context(), ch); err != nil {
		return err
	}
	body, err := jsonv1.Marshal(options)
	if err != nil {
		return err
	}
	return httpjson.Write(w, http.StatusOK, jsontext.Value(body))
}

// takeChallenge returns a challenge that this session started and uses it up.
func (l *Login) takeChallenge(r *http.Request, kind, challenge string) (Challenge, webauthn.SessionData, error) {
	var data webauthn.SessionData
	wrong := problem.New(http.StatusForbidden, "invalid_challenge", "That passkey prompt is too old or was already used. Try again.")
	ctx := r.Context()
	ch, err := l.Records.Challenges.Get(ctx, "challenge#"+challenge)
	if errors.Is(err, table.ErrNotFound) {
		return ch, data, wrong
	}
	if err != nil {
		return ch, data, err
	}
	if ch.Session != fromContext(ctx).Key || ch.Kind != kind || l.Now().Unix() >= ch.ExpiresAt {
		return ch, data, wrong
	}
	if err := l.useOnce(ctx, ch.Key); err != nil {
		return ch, data, wrong
	}
	return ch, data, jsonv1.Unmarshal(ch.Data, &data)
}

func (l *Login) useOnce(ctx context.Context, id string) error {
	err := auth.UseOnce(ctx, l.UsedIDs, id, l.Now())
	if errors.Is(err, auth.ErrReplay) {
		return problem.New(http.StatusForbidden, "already_used", "That was already used. Start again.")
	}
	return err
}

// refused logs why and tells the caller only that it failed.
func (l *Login) refused(err error) error {
	reason := err.Error()
	if pe, ok := errors.AsType[*protocol.Error](err); ok {
		reason = pe.Details + ": " + pe.DevInfo
	}
	l.Log.Warn("a passkey was refused", "reason", reason)
	return problem.New(http.StatusForbidden, "passkey_refused", "The passkey was not accepted.")
}

// newCode answers valetctl admin passkey-enroll.
func (l *Login) newCode(w http.ResponseWriter, r *http.Request) error {
	rec, _, err := l.loadPasskeys(r.Context())
	if err != nil {
		return err
	}
	if len(rec.List) > 0 {
		return problem.New(http.StatusConflict, "passkey_exists",
			"There is a passkey already. Add another one in the dashboard, or run valetctl admin passkey-reset if you lost it.")
	}
	code, until := rand.Text(), l.Now().Add(enrollTime)
	if err := l.Records.Codes.Put(r.Context(), EnrollCode{Key: codeKey(code), ExpiresAt: until.Unix()}); err != nil {
		return err
	}
	return httpjson.Write(w, http.StatusOK, struct {
		Code      string    `json:"code"`
		ExpiresAt time.Time `json:"expires_at"`
		URL       string    `json:"url"`
	}{code, until, l.Dashboard.String()})
}

// reset forgets every passkey, for an owner who has lost theirs. The empty record
// stays, because its revision goes on. Without it, a check that is still running
// could write an old passkey back over the new ones.
func (l *Login) reset(w http.ResponseWriter, r *http.Request) error {
	for {
		rec, err := l.Records.Passkeys.Get(r.Context(), passkeysKey)
		if errors.Is(err, table.ErrNotFound) {
			break
		}
		if err != nil {
			return err
		}
		rec.List = nil
		if err := l.Records.Passkeys.Put(r.Context(), rec); err == nil {
			break
		} else if !errors.Is(err, table.ErrConflict) {
			return err
		}
	}
	l.Log.Warn("all passkeys were removed")
	httpjson.NoContent(w)
	return nil
}
