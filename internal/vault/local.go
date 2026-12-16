package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sort"
)

const DataKeySize = 32

// LocalKeyProvider imitates KMS with an in-process master key, for dev and
// tests only. The encryption context is GCM additional data, so a key
// decrypted under a different context fails, like KMS (S3).
type LocalKeyProvider struct {
	aead cipher.AEAD
}

var _ KeyProvider = (*LocalKeyProvider)(nil)

// NewLocalKeyProvider keeps its own copy of master; the caller may zero it.
func NewLocalKeyProvider(master []byte) (*LocalKeyProvider, error) {
	if len(master) != DataKeySize {
		return nil, fmt.Errorf("vault: local master key must be %d bytes, got %d", DataKeySize, len(master))
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &LocalKeyProvider{aead: aead}, nil
}

// NewEphemeralLocalKeyProvider holds a random master key in memory only, so
// anything sealed with it is unreadable after a restart.
func NewEphemeralLocalKeyProvider() (*LocalKeyProvider, error) {
	master := make([]byte, DataKeySize)
	defer Zero(master)
	if _, err := rand.Read(master); err != nil {
		return nil, err
	}
	return NewLocalKeyProvider(master)
}

func (p *LocalKeyProvider) GenerateDataKey(_ context.Context, encCtx map[string]string) (plaintext, encrypted []byte, err error) {
	plaintext = make([]byte, DataKeySize)
	if _, err := rand.Read(plaintext); err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		Zero(plaintext)
		return nil, nil, err
	}
	encrypted = p.aead.Seal(nonce, nonce, plaintext, encodeContext(encCtx))
	return plaintext, encrypted, nil
}

func (p *LocalKeyProvider) Decrypt(_ context.Context, encrypted []byte, encCtx map[string]string) ([]byte, error) {
	n := p.aead.NonceSize()
	if len(encrypted) < n+p.aead.Overhead() {
		return nil, ErrDecrypt
	}
	plaintext, err := p.aead.Open(nil, encrypted[:n], encrypted[n:], encodeContext(encCtx))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// encodeContext length-prefixes sorted keys and values, so {"a":"bc"} and
// {"ab":"c"} differ.
func encodeContext(encCtx map[string]string) []byte {
	keys := make([]string, 0, len(encCtx))
	for k := range encCtx {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []byte
	for _, k := range keys {
		out = binary.BigEndian.AppendUint32(out, uint32(len(k)))
		out = append(out, k...)
		v := encCtx[k]
		out = binary.BigEndian.AppendUint32(out, uint32(len(v)))
		out = append(out, v...)
	}
	return out
}
