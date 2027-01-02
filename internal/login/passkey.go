package login

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	jsonv1 "encoding/json" // go-webauthn's types are written for it
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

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
	for pattern, h := range map[string]problem.HandlerFunc{
		"GET /admin/passkeys":                l.listPasskeys,
		"POST /admin/passkeys/options":       l.startRegistration,
		"POST /admin/passkeys":               l.finishRegistration,
		"POST /admin/passkeys/check/options": l.startCheck,
		"POST /admin/passkeys/check":         l.finishCheck,
	} {
		mux.Handle(pattern, l.cors(l.owner(problem.Handler(l.Log, h))))
	}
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
