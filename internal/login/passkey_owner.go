package login

import (
	"crypto/rand"
	"errors"
	"net/http"
	"time"

	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

// OwnerCLI serves the passkey commands of valetctl. It must never be reachable
// with a dashboard session: a stolen one could then enrol a passkey of its own.
func (l *Login) OwnerCLI() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /passkeys/code", problem.Handler(l.Log, l.newCode))
	mux.Handle("DELETE /passkeys", problem.Handler(l.Log, l.reset))
	return mux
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
