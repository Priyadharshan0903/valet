package vault

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"
)

const (
	// MaxValueSize keeps a sealed record well under DynamoDB's 400 KB limit.
	MaxValueSize = 64 << 10

	// PreviousTTL is how long the old version of a rotated secret is kept.
	PreviousTTL = 24 * time.Hour

	// AnyRevision changes a secret whatever its revision is.
	AnyRevision = -1

	// Shorter values get no fingerprint, because 4 characters would give away
	// too much of them.
	minFingerprintLen = 12
)

var (
	ErrValueTooLarge  = errors.New("vault: secret value is larger than 64 KB")
	ErrPolicyRequired = errors.New("vault: a new secret needs a policy")
	ErrExists         = errors.New("vault: the secret already exists")
)

// Secrets is the only way the rest of Valet creates, changes and lists
// secrets. It has no method that returns a value.
type Secrets struct {
	keys  KeyProvider
	store SecretStore
	now   func() time.Time
}

func NewSecrets(keys KeyProvider, store SecretStore, now func() time.Time) *Secrets {
	return &Secrets{keys: keys, store: store, now: now}
}

// Set creates name, or rotates it if it exists. policy must be Checked. It may
// be nil when rotating, and then the old policy stays. The caller keeps
// ownership of value and must zero it.
//
// revision is the one the caller has seen, or 0 if the caller expects a new secret.
// If the secret has changed since, nothing is saved. AnyRevision skips the check.
func (s *Secrets) Set(ctx context.Context, name string, value []byte, policy *Policy, revision int) (meta SecretMeta, created bool, err error) {
	if len(value) > MaxValueSize {
		return SecretMeta{}, false, ErrValueTooLarge
	}
	rec, _, err := s.read(ctx, name)
	switch {
	case errors.Is(err, ErrNotFound):
		if revision > 0 {
			return SecretMeta{}, false, ErrConflict
		}
		if policy == nil {
			return SecretMeta{}, false, ErrPolicyRequired
		}
		created = true
		rec = SecretRecord{Name: name, CreatedAt: s.now()}
	case err != nil:
		return SecretMeta{}, false, err
	case revision == 0:
		return SecretMeta{}, false, ErrExists
	case revision != AnyRevision && revision != rec.Revision:
		return SecretMeta{}, false, ErrConflict
	default:
		prev := rec.Current
		rec.Previous = &prev
		rec.RotatedAt = s.now()
	}
	if policy != nil {
		rec.Policy = policy.clone()
	}
	rec.Fingerprint = fingerprint(value)
	if rec.Current, err = Seal(ctx, s.keys, name, rec.Current.Version+1, value); err != nil {
		return SecretMeta{}, false, err
	}
	if err := s.store.Put(ctx, rec); err != nil {
		return SecretMeta{}, false, err
	}
	rec.Revision++
	return rec.Meta(), created, nil
}

// SetPolicy replaces the policy of an existing secret. policy must be Checked.
// revision works as in Set.
func (s *Secrets) SetPolicy(ctx context.Context, name string, policy Policy, revision int) (SecretMeta, error) {
	rec, _, err := s.read(ctx, name)
	if err != nil {
		return SecretMeta{}, err
	}
	if revision != AnyRevision && revision != rec.Revision {
		return SecretMeta{}, ErrConflict
	}
	rec.Policy = policy.clone()
	if err := s.store.Put(ctx, rec); err != nil {
		return SecretMeta{}, err
	}
	rec.Revision++
	return rec.Meta(), nil
}

func (s *Secrets) List(ctx context.Context) ([]SecretMeta, error) { return s.store.List(ctx) }

func (s *Secrets) Delete(ctx context.Context, name string) error { return s.store.Delete(ctx, name) }

// read returns a record without its previous version once that is 24 h old. It
// saves nothing, so the revision is still the one that the owner has seen.
// DynamoDB's TTL cannot do this, because it deletes whole items.
func (s *Secrets) read(ctx context.Context, name string) (rec SecretRecord, expired bool, err error) {
	rec, err = s.store.Get(ctx, name)
	if err != nil || rec.Previous == nil || s.now().Sub(rec.RotatedAt) < PreviousTTL {
		return rec, false, err
	}
	rec.Previous = nil
	return rec, true, nil
}

// load is read for a secret that is about to be used. No change follows that would
// save the record, so it drops the old version from the store itself.
func (s *Secrets) load(ctx context.Context, name string) (SecretRecord, error) {
	rec, expired, err := s.read(ctx, name)
	if err != nil || !expired {
		return rec, err
	}
	err = s.store.Put(ctx, rec)
	if errors.Is(err, ErrConflict) {
		// Another request dropped it first, or the owner changed the secret. Either
		// way the stored record is the right one, and this request must not fail.
		return s.store.Get(ctx, name)
	}
	if err != nil {
		return SecretRecord{}, err
	}
	rec.Revision++
	return rec, nil
}

// fingerprint is the last 4 characters of a value, or "" for a short one.
func fingerprint(value []byte) string {
	if utf8.RuneCount(value) < minFingerprintLen {
		return ""
	}
	i := len(value)
	for range 4 {
		_, size := utf8.DecodeLastRune(value[:i])
		i -= size
	}
	return string(value[i:])
}
