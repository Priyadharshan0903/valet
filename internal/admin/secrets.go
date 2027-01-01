package admin

import (
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// maxBody leaves room for JSON escapes around the largest value.
const maxBody = 6*vault.MaxValueSize + 64<<10

// ReservedPrefix marks names Valet keeps for itself, such as its token signing
// key (P8).
const ReservedPrefix = "VALET_"

// secretPolicy and secretMeta mirror SecretPolicy and SecretMeta in
// web/src/api/types.ts. Neither can carry a value (S1).
type secretPolicy struct {
	AllowedHosts   []string `json:"allowed_hosts"`
	AllowedRoutes  []string `json:"allowed_routes"`
	AllowedIn      []string `json:"allowed_in"`
	ApprovalRoutes []string `json:"approval_routes"`
}

type secretMeta struct {
	Name        string       `json:"name"`
	Fingerprint string       `json:"fingerprint"`
	Revision    int          `json:"revision"`
	Version     int          `json:"version"`
	Policy      secretPolicy `json:"policy"`
	CreatedAt   time.Time    `json:"created_at"`
	RotatedAt   *time.Time   `json:"rotated_at"`
	LastUsedAt  *time.Time   `json:"last_used_at"`
}

// secretValue decodes a JSON string straight into bytes. A Go string could
// never be zeroed (S5).
type secretValue []byte

func (v *secretValue) UnmarshalJSON(raw []byte) error {
	value, err := jsontext.AppendUnquote([]byte(nil), raw)
	if err != nil {
		vault.Zero(value)
		return errors.New("value must be a string")
	}
	*v = value
	return nil
}

func (a *API) listSecrets(w http.ResponseWriter, r *http.Request) error {
	metas, err := a.secrets.List(r.Context())
	if err != nil {
		return err
	}
	out := make([]secretMeta, len(metas))
	for i, m := range metas {
		out[i] = toSecretMeta(m)
	}
	return httpjson.Write(w, http.StatusOK, out)
}

// putSecret creates a secret, or rotates it if it exists.
func (a *API) putSecret(w http.ResponseWriter, r *http.Request) error {
	name, err := secretName(r)
	if err != nil {
		return err
	}
	var in struct {
		Value    secretValue   `json:"value"`
		Policy   *secretPolicy `json:"policy"`
		Revision *int          `json:"revision"`
	}
	defer func() { vault.Zero(in.Value) }()
	if err := httpjson.Decode(w, r, maxBody, &in); err != nil {
		return err
	}
	if len(in.Value) == 0 {
		return problem.New(http.StatusBadRequest, "invalid_value", "The value is empty.")
	}
	var policy *vault.Policy
	if in.Policy != nil {
		p, err := in.Policy.checked()
		if err != nil {
			return err
		}
		policy = &p
	}

	meta, created, err := a.secrets.Set(r.Context(), name, in.Value, policy, expected(in.Revision))
	if err != nil {
		return secretError(err)
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return httpjson.Write(w, status, toSecretMeta(meta))
}

func (a *API) setPolicy(w http.ResponseWriter, r *http.Request) error {
	name, err := secretName(r)
	if err != nil {
		return err
	}
	var in struct {
		secretPolicy
		Revision *int `json:"revision"`
	}
	if err := httpjson.Decode(w, r, maxBody, &in); err != nil {
		return err
	}
	policy, err := in.secretPolicy.checked()
	if err != nil {
		return err
	}
	meta, err := a.secrets.SetPolicy(r.Context(), name, policy, expected(in.Revision))
	if err != nil {
		return secretError(err)
	}
	return httpjson.Write(w, http.StatusOK, toSecretMeta(meta))
}

// expected is the revision a change is based on. A caller that leaves it out
// changes the secret as it is.
func expected(revision *int) int {
	if revision == nil || *revision < 0 {
		return vault.AnyRevision
	}
	return *revision
}

func (a *API) deleteSecret(w http.ResponseWriter, r *http.Request) error {
	name, err := secretName(r)
	if err != nil {
		return err
	}
	if err := a.secrets.Delete(r.Context(), name); err != nil {
		return secretError(err)
	}
	httpjson.NoContent(w)
	return nil
}

func secretName(r *http.Request) (string, error) {
	name := r.PathValue("name")
	if !vault.ValidName(name) {
		return "", problem.New(http.StatusBadRequest, "invalid_name", "A secret name uses A-Z, 0-9 and _, starts with a letter and has at most 64 characters.")
	}
	if strings.HasPrefix(name, ReservedPrefix) {
		return "", problem.New(http.StatusBadRequest, "reserved_name", "Names starting with "+ReservedPrefix+" are reserved for Valet itself.")
	}
	return name, nil
}

func secretError(err error) error {
	switch {
	case errors.Is(err, vault.ErrNotFound):
		return problem.New(http.StatusNotFound, "secret_not_found", "There is no secret with that name.")
	case errors.Is(err, vault.ErrConflict):
		return problem.New(http.StatusConflict, "conflict", "The secret has changed since you loaded it. Load it again and repeat your change.")
	case errors.Is(err, vault.ErrExists):
		return problem.New(http.StatusConflict, "secret_exists", "There is already a secret with that name. Rotate it, or choose another name.")
	case errors.Is(err, vault.ErrPolicyRequired):
		return problem.New(http.StatusBadRequest, "invalid_policy", "A new secret needs a policy with at least one allowed host.")
	case errors.Is(err, vault.ErrValueTooLarge):
		return problem.New(http.StatusRequestEntityTooLarge, "value_too_large", "The value must be at most 64 KB.")
	}
	return err
}

func (p secretPolicy) checked() (vault.Policy, error) {
	out, err := vault.Policy(p).Checked()
	if err != nil {
		return vault.Policy{}, problem.New(http.StatusBadRequest, "invalid_policy", err.Error())
	}
	return out, nil
}

func toSecretMeta(m vault.SecretMeta) secretMeta {
	return secretMeta{
		Name:        m.Name,
		Fingerprint: m.Fingerprint,
		Revision:    m.Revision,
		Version:     m.Version,
		Policy:      secretPolicy(m.Policy),
		CreatedAt:   m.CreatedAt,
		RotatedAt:   timeOrNull(m.RotatedAt),
		LastUsedAt:  timeOrNull(m.LastUsedAt),
	}
}

func timeOrNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
