package admin

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

const maxClientBody = 64 << 10

// clientScope, clientJSON and publicJWK mirror ClientScope, Client and PublicJwk
// in web/src/api/types.ts.
type clientScope struct {
	Secrets         []string `json:"secrets"`
	Routes          []string `json:"routes"`
	RateLimitPerMin int      `json:"rate_limit_per_min"`
}

type clientJSON struct {
	ClientID     string      `json:"client_id"`
	Name         string      `json:"name"`
	JKT          string      `json:"jkt"`
	Scope        clientScope `json:"scope"`
	Status       string      `json:"status"`
	TokenVersion int         `json:"token_version"`
	CreatedAt    time.Time   `json:"created_at"`
	LastSeenAt   *time.Time  `json:"last_seen_at"`
}

type publicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	D   string `json:"d"` // only to refuse it with a clear message
}

func (j publicJWK) key() (ed25519.PublicKey, error) {
	if j.D != "" {
		return nil, problem.New(http.StatusBadRequest, "private_key_sent",
			`This key holds the private part ("d"). Treat it as leaked: make a new key pair and send only the public part.`)
	}
	x, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil || len(x) != ed25519.PublicKeySize || j.Kty != "OKP" || j.Crv != "Ed25519" {
		return nil, problem.New(http.StatusBadRequest, "invalid_public_jwk", "The public key must be an Ed25519 JWK.")
	}
	return x, nil
}

func (a *API) listClients(w http.ResponseWriter, r *http.Request) error {
	all, err := a.clients.List(r.Context())
	if err != nil {
		return err
	}
	out := make([]clientJSON, len(all))
	for i, c := range all {
		out[i] = toClientJSON(c)
	}
	return httpjson.Write(w, http.StatusOK, out)
}

func (a *API) createClient(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name      string      `json:"name"`
		PublicJWK publicJWK   `json:"public_jwk"`
		Scope     clientScope `json:"scope"`
	}
	if err := httpjson.Decode(w, r, maxClientBody, &in); err != nil {
		return err
	}
	if !clients.ValidName(in.Name) {
		return problem.New(http.StatusBadRequest, "invalid_name", "A client name uses lowercase letters, digits and dashes, and has 2 to 63 characters.")
	}
	key, err := in.PublicJWK.key()
	if err != nil {
		return err
	}
	scope, err := in.Scope.checked()
	if err != nil {
		return err
	}
	c, err := a.clients.Create(r.Context(), in.Name, key, scope)
	if err != nil {
		return clientError(err)
	}
	return httpjson.Write(w, http.StatusCreated, toClientJSON(c))
}

// setClientScope needs a passkey only to widen the scope. The registry decides,
// with the scope that is stored at that moment.
func (a *API) setClientScope(w http.ResponseWriter, r *http.Request, stepUp StepUp) error {
	var in clientScope
	if err := httpjson.Decode(w, r, maxClientBody, &in); err != nil {
		return err
	}
	scope, err := in.checked()
	if err != nil {
		return err
	}
	c, err := a.clients.SetScope(r.Context(), r.PathValue("id"), scope, func() error { return stepUp(r) })
	if err != nil {
		return clientError(err)
	}
	return httpjson.Write(w, http.StatusOK, toClientJSON(c))
}

func (a *API) revokeClient(w http.ResponseWriter, r *http.Request) error {
	c, err := a.clients.Revoke(r.Context(), r.PathValue("id"))
	if err != nil {
		return clientError(err)
	}
	return httpjson.Write(w, http.StatusOK, toClientJSON(c))
}

func (s clientScope) checked() (clients.Scope, error) {
	out, err := clients.Scope(s).Checked()
	if err != nil {
		return clients.Scope{}, problem.New(http.StatusBadRequest, "invalid_scope", err.Error())
	}
	return out, nil
}

func clientError(err error) error {
	switch {
	case errors.Is(err, clients.ErrNotFound):
		return problem.New(http.StatusNotFound, "client_not_found", "There is no client with that ID.")
	case errors.Is(err, clients.ErrExists):
		return problem.New(http.StatusConflict, "client_exists", "A client with that name or key is already registered.")
	case errors.Is(err, clients.ErrConflict):
		return problem.New(http.StatusConflict, "conflict", "The client was changed at the same moment. Try again.")
	}
	return err
}

func toClientJSON(c clients.Client) clientJSON {
	s := clientScope(c.Scope)
	if s.Secrets == nil {
		s.Secrets = []string{}
	}
	if s.Routes == nil {
		s.Routes = []string{}
	}
	return clientJSON{
		ClientID: c.ID, Name: c.Name, JKT: c.JKT, Scope: s, Status: c.Status, TokenVersion: c.TokenVersion,
		CreatedAt: c.CreatedAt, LastSeenAt: timeOrNull(c.LastSeenAt),
	}
}
