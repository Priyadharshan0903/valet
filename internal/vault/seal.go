package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
)

var ErrInvalidName = errors.New("vault: secret name must match ^[A-Z][A-Z0-9_]{0,63}$")

// ValidName reports whether name matches ^[A-Z][A-Z0-9_]{0,63}$.
func ValidName(name string) bool {
	if len(name) == 0 || len(name) > 64 || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, c := range []byte(name[1:]) {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// Seal encrypts value under a fresh data key (S2). The data key is bound to
// name by the KMS encryption context (S3), and the ciphertext to name and
// version by the GCM additional data.
func Seal(ctx context.Context, kp KeyProvider, name string, version int, value []byte) (Sealed, error) {
	if !ValidName(name) {
		return Sealed{}, ErrInvalidName
	}
	if version < 1 {
		return Sealed{}, fmt.Errorf("vault: version must be at least 1, got %d", version)
	}
	if len(value) == 0 {
		return Sealed{}, errors.New("vault: secret value is empty")
	}

	key, encKey, err := kp.GenerateDataKey(ctx, encryptionContext(name))
	if err != nil {
		return Sealed{}, fmt.Errorf("vault: generate data key: %w", err)
	}
	defer Zero(key)
	aead, err := newAEAD(key)
	if err != nil {
		return Sealed{}, err
	}

	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce) // never fails since Go 1.24
	return Sealed{
		Ciphertext:       aead.Seal(nil, nonce, value, additionalData(name, version)),
		Nonce:            nonce,
		EncryptedDataKey: encKey,
		Version:          version,
	}, nil
}

// Open decrypts s, which must have been sealed for name. A tampered or moved
// value returns ErrDecrypt. Callers must zero the returned plaintext (S5).
func Open(ctx context.Context, kp KeyProvider, name string, s Sealed) ([]byte, error) {
	if !ValidName(name) {
		return nil, ErrInvalidName
	}
	key, err := kp.Decrypt(ctx, s.EncryptedDataKey, encryptionContext(name))
	if err != nil {
		return nil, err
	}
	defer Zero(key)
	aead, err := newAEAD(key)
	if err != nil || len(s.Nonce) != aead.NonceSize() {
		return nil, ErrDecrypt
	}
	plaintext, err := aead.Open(nil, s.Nonce, s.Ciphertext, additionalData(name, s.Version))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != DataKeySize {
		return nil, fmt.Errorf("vault: data key must be %d bytes, got %d", DataKeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encryptionContext(name string) map[string]string {
	return map[string]string{"app": "valet", "secret": name}
}

// additionalData is "name|version". ValidName forbids "|", so it is unambiguous.
func additionalData(name string, version int) []byte {
	return []byte(name + "|" + strconv.Itoa(version))
}
