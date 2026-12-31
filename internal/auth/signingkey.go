package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// AdminTable is valet_admin (PLAN.md section 4). It holds single records of
// different kinds, told apart by their ID.
var AdminTable = dynamo.Table{Name: "valet_admin", Key: "id", TTL: true}

// signingKeyName is reserved (P8), so no user secret can take its place.
const signingKeyName = "VALET_SIGNING_KEY"

// SealedKey is the token signing key as it is stored.
type SealedKey struct {
	table.Row
	ID               string `dynamodbav:"id"`
	Ciphertext       []byte `dynamodbav:"ciphertext"`
	Nonce            []byte `dynamodbav:"nonce"`
	EncryptedDataKey []byte `dynamodbav:"encrypted_data_key"`
	Version          int    `dynamodbav:"version"`
}

// signingKey loads the Ed25519 key that signs access tokens. The first caller
// ever creates it. Envelope encryption protects it like any other secret.
type signingKey struct {
	keys  vault.KeyProvider
	table *table.Table[SealedKey]

	mu  sync.Mutex
	key ed25519.PrivateKey
}

func (s *signingKey) get(ctx context.Context) (ed25519.PrivateKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil {
		return s.key, nil
	}
	rec, err := s.table.Get(ctx, signingKeyName)
	if errors.Is(err, table.ErrNotFound) {
		if err := s.create(ctx); err != nil && !errors.Is(err, table.ErrConflict) {
			return nil, err
		}
		// After a conflict, another instance has just made the key. Either way, the
		// stored one is the only one that counts.
		rec, err = s.table.Get(ctx, signingKeyName)
	}
	if err != nil {
		return nil, fmt.Errorf("auth: load the signing key: %w", err)
	}
	seed, err := vault.Open(ctx, s.keys, signingKeyName, vault.Sealed{
		Ciphertext: rec.Ciphertext, Nonce: rec.Nonce, EncryptedDataKey: rec.EncryptedDataKey, Version: rec.Version,
	})
	if err != nil {
		return nil, fmt.Errorf("auth: open the signing key: %w", err)
	}
	defer vault.Zero(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("auth: the stored signing key has the wrong size")
	}
	s.key = ed25519.NewKeyFromSeed(seed)
	return s.key, nil
}

func (s *signingKey) create(ctx context.Context) error {
	seed := make([]byte, ed25519.SeedSize)
	defer vault.Zero(seed)
	rand.Read(seed) // never fails since Go 1.24
	sealed, err := vault.Seal(ctx, s.keys, signingKeyName, 1, seed)
	if err != nil {
		return err
	}
	return s.table.Put(ctx, SealedKey{
		ID: signingKeyName, Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, EncryptedDataKey: sealed.EncryptedDataKey, Version: sealed.Version,
	})
}
