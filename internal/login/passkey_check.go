package login

import (
	"encoding/base64"
	jsonv1 "encoding/json" // go-webauthn's types are written for it
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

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
