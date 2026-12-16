// Package vault stores secrets with envelope encryption. Stores hold only
// sealed values, and nothing List returns carries a secret (invariant S1).
package vault

import (
	"context"
	"errors"
	"time"
)

var ErrNotFound = errors.New("vault: secret not found")

// ErrDecrypt means a data key or ciphertext was tampered with or moved.
var ErrDecrypt = errors.New("vault: decryption failed")

// KeyProvider issues per-secret data keys. Decrypt with a different encCtx
// must fail (S3). Callers must zero the returned plaintext.
type KeyProvider interface {
	GenerateDataKey(ctx context.Context, encCtx map[string]string) (plaintext, encrypted []byte, err error)
	Decrypt(ctx context.Context, encrypted []byte, encCtx map[string]string) (plaintext []byte, err error)
}

// SecretStore persists sealed secrets. Get and Delete return ErrNotFound.
type SecretStore interface {
	Put(ctx context.Context, rec SecretRecord) error
	Get(ctx context.Context, name string) (SecretRecord, error)
	List(ctx context.Context) ([]SecretMeta, error) // sorted by name
	Delete(ctx context.Context, name string) error
}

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
	Current     Sealed
	Previous    *Sealed // kept for 24 hours after a rotation
	Fingerprint string  // last 4 characters, for display
	Policy      Policy
	CreatedAt   time.Time
	RotatedAt   time.Time
	LastUsedAt  time.Time
}

// SecretMeta is the public view of a secret: no value fields.
type SecretMeta struct {
	Name        string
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
		AllowedHosts:   cloneStrings(p.AllowedHosts),
		AllowedRoutes:  cloneStrings(p.AllowedRoutes),
		AllowedIn:      cloneStrings(p.AllowedIn),
		ApprovalRoutes: cloneStrings(p.ApprovalRoutes),
	}
}

func (s Sealed) clone() Sealed {
	return Sealed{
		Ciphertext:       cloneBytes(s.Ciphertext),
		Nonce:            cloneBytes(s.Nonce),
		EncryptedDataKey: cloneBytes(s.EncryptedDataKey),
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

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s...)
}
