package login

import (
	"context"
	jsonv1 "encoding/json" // go-webauthn's types are written for it
	"encoding/json/jsontext"
	"errors"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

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
