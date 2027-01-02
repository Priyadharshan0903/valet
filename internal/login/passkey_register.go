package login

import (
	"context"
	"encoding/base64"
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

	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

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
