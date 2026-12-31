package vault

import (
	"context"
	"time"
)

// usedAtPrecision limits how often a busy secret writes last_used_at.
const usedAtPrecision = time.Minute

// Opener decrypts values for the proxy. It is a separate type from Secrets, so
// admin code, which only holds a Secrets, has no way to reach a value (S1).
type Opener struct {
	secrets *Secrets
}

func NewOpener(s *Secrets) *Opener { return &Opener{secrets: s} }

// Load returns the sealed record, so its policy can be checked before anything
// is decrypted.
func (o *Opener) Load(ctx context.Context, name string) (SecretRecord, error) {
	return o.secrets.load(ctx, name)
}

// Value decrypts the current version. The caller must zero it (S5).
func (o *Opener) Value(ctx context.Context, rec SecretRecord) ([]byte, error) {
	return Open(ctx, o.secrets.keys, rec.Name, rec.Current)
}

// Used records that rec was used now.
func (o *Opener) Used(ctx context.Context, rec SecretRecord) error {
	now := o.secrets.now()
	if now.Sub(rec.LastUsedAt) < usedAtPrecision {
		return nil
	}
	return o.secrets.store.Touch(ctx, rec.Name, now)
}
