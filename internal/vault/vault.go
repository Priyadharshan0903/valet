// Package vault stores secrets with envelope encryption. Stores hold only
// sealed values, and nothing List returns carries a secret (invariant S1).
package vault

import (
	"context"
	"errors"
	"slices"
	"time"
)

var ErrNotFound = errors.New("vault: secret not found")

// ErrDecrypt means a data key or ciphertext was tampered with or moved.
var ErrDecrypt = errors.New("vault: decryption failed")

// ErrConflict means the record changed since it was read.
var ErrConflict = errors.New("vault: secret was changed by someone else, try again")

// KeyProvider issues per-secret data keys. Decrypt with a different encCtx
// must fail (S3). Callers must zero the returned plaintext.
type KeyProvider interface {
	GenerateDataKey(ctx context.Context, encCtx map[string]string) (plaintext, encrypted []byte, err error)
	Decrypt(ctx context.Context, encrypted []byte, encCtx map[string]string) (plaintext []byte, err error)
}

// SecretStore persists sealed secrets. Get, Delete and Touch return ErrNotFound.
//
// Put saves rec only if the stored record still has rec.Revision, and returns
// ErrConflict otherwise. Revision 0 means the secret must not exist yet. So two
// changes at the same moment cannot silently undo each other, not even if one
// deletes the secret and creates it again.
type SecretStore interface {
	Put(ctx context.Context, rec SecretRecord) error
	Get(ctx context.Context, name string) (SecretRecord, error)
	List(ctx context.Context) ([]SecretMeta, error) // sorted by name
	Delete(ctx context.Context, name string) error

	// Touch sets LastUsedAt and nothing else. It does not change the revision,
	// so using a secret never makes an edit by the owner fail.
	Touch(ctx context.Context, name string, usedAt time.Time) error

	// DropPrevious removes the previous version, and nothing else, from a secret
	// that was last rotated at rotatedAt. If that has changed, or the secret is
	// gone, it does nothing. It keeps the revision for the same reason as Touch.
	DropPrevious(ctx context.Context, name string, rotatedAt time.Time) error
}

// Sealed is one encrypted version of a value. It never holds plaintext.
type Sealed struct {
	Ciphertext       []byte
	Nonce            []byte
	EncryptedDataKey []byte
	Version          int
}

// Policy limits where a secret may be used. See PLAN.md section 4.
type Policy struct {
	AllowedHosts   []string // exact hostnames, no wildcards
	AllowedRoutes  []string // "GET /user/repos"; empty means every route (P5)
	AllowedIn      []string // "headers", "query", "body"; default headers
	ApprovalRoutes []string
}

type SecretRecord struct {
	Name        string
	Revision    int // see nextRevision
	Current     Sealed
	Previous    *Sealed // kept for 24 hours after a rotation
	Fingerprint string  // last 4 characters, for display
	Policy      Policy
	CreatedAt   time.Time
	RotatedAt   time.Time
	LastUsedAt  time.Time
}

// nextRevision is the revision of r once it is saved. It goes up by one each time.
// A new secret starts at its time of creation, so it never repeats a revision of a
// deleted secret with the same name.
func (r SecretRecord) nextRevision() int {
	if r.Revision == 0 {
		return max(1, int(r.CreatedAt.UnixMilli()))
	}
	return r.Revision + 1
}

// SecretMeta is the public view of a secret: no value fields.
type SecretMeta struct {
	Name        string
	Revision    int
	Version     int
	Fingerprint string
	Policy      Policy
	CreatedAt   time.Time
	RotatedAt   time.Time
	LastUsedAt  time.Time
}

func (r SecretRecord) Meta() SecretMeta {
	return SecretMeta{
		Name:        r.Name,
		Revision:    r.Revision,
		Version:     r.Current.Version,
		Fingerprint: r.Fingerprint,
		Policy:      r.Policy.clone(),
		CreatedAt:   r.CreatedAt,
		RotatedAt:   r.RotatedAt,
		LastUsedAt:  r.LastUsedAt,
	}
}

// Zero clears b. Best effort: the runtime may hold other copies (S5).
func Zero(b []byte) {
	clear(b)
}

func (p Policy) clone() Policy {
	return Policy{
		AllowedHosts:   slices.Clone(p.AllowedHosts),
		AllowedRoutes:  slices.Clone(p.AllowedRoutes),
		AllowedIn:      slices.Clone(p.AllowedIn),
		ApprovalRoutes: slices.Clone(p.ApprovalRoutes),
	}
}

func (s Sealed) clone() Sealed {
	return Sealed{
		Ciphertext:       slices.Clone(s.Ciphertext),
		Nonce:            slices.Clone(s.Nonce),
		EncryptedDataKey: slices.Clone(s.EncryptedDataKey),
		Version:          s.Version,
	}
}

func (r SecretRecord) clone() SecretRecord {
	out := r
	out.Current = r.Current.clone()
	if r.Previous != nil {
		prev := r.Previous.clone()
		out.Previous = &prev
	}
	out.Policy = r.Policy.clone()
	return out
}
