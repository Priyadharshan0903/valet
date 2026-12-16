package vault

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// TESTONLY values: never a real credential.
var testValue = []byte("TESTONLY-not-a-real-secret-value")

// spyProvider wraps a KeyProvider, keeps the plaintext keys it hands out so
// tests can check they were zeroed, and can fail on demand.
type spyProvider struct {
	KeyProvider
	keys [][]byte
	err  error
}

func (p *spyProvider) GenerateDataKey(ctx context.Context, encCtx map[string]string) ([]byte, []byte, error) {
	if p.err != nil {
		return nil, nil, p.err
	}
	k, e, err := p.KeyProvider.GenerateDataKey(ctx, encCtx)
	p.keys = append(p.keys, k)
	return k, e, err
}

func (p *spyProvider) Decrypt(ctx context.Context, enc []byte, encCtx map[string]string) ([]byte, error) {
	if p.err != nil {
		return nil, p.err
	}
	k, err := p.KeyProvider.Decrypt(ctx, enc, encCtx)
	p.keys = append(p.keys, k)
	return k, err
}

func mustSeal(t *testing.T, kp KeyProvider, name string, version int) Sealed {
	t.Helper()
	s, err := Seal(context.Background(), kp, name, version, testValue)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealOpenRoundTrip(t *testing.T) {
	kp := newTestProvider(t)
	s := mustSeal(t, kp, "GITHUB_TOKEN", 1)

	if bytes.Contains(s.Ciphertext, testValue) {
		t.Fatal("ciphertext contains the plaintext")
	}
	if len(s.Nonce) != 12 || s.Version != 1 || len(s.EncryptedDataKey) == 0 {
		t.Fatalf("unexpected sealed shape: nonce %d bytes, version %d, key %d bytes", len(s.Nonce), s.Version, len(s.EncryptedDataKey))
	}

	got, err := Open(context.Background(), kp, "GITHUB_TOKEN", s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, testValue) {
		t.Fatal("opened value differs from the sealed one")
	}
}

func TestSealUsesFreshKeyAndNonce(t *testing.T) {
	kp := newTestProvider(t)
	a := mustSeal(t, kp, "A", 1)
	b := mustSeal(t, kp, "A", 1)
	if bytes.Equal(a.Nonce, b.Nonce) || bytes.Equal(a.EncryptedDataKey, b.EncryptedDataKey) || bytes.Equal(a.Ciphertext, b.Ciphertext) {
		t.Fatal("two seals of the same value share a nonce, key or ciphertext")
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	kp := newTestProvider(t)
	tests := []struct {
		name   string
		mutate func(*Sealed)
	}{
		{"ciphertext bit flip", func(s *Sealed) { s.Ciphertext[0] ^= 1 }},
		{"ciphertext truncated", func(s *Sealed) { s.Ciphertext = s.Ciphertext[:len(s.Ciphertext)-1] }},
		{"nonce bit flip", func(s *Sealed) { s.Nonce[0] ^= 1 }},
		{"nonce wrong length", func(s *Sealed) { s.Nonce = s.Nonce[:8] }},
		{"encrypted data key bit flip", func(s *Sealed) { s.EncryptedDataKey[len(s.EncryptedDataKey)-1] ^= 1 }},
		{"encrypted data key empty", func(s *Sealed) { s.EncryptedDataKey = nil }},
		{"version changed", func(s *Sealed) { s.Version = 2 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mustSeal(t, kp, "GITHUB_TOKEN", 1)
			tt.mutate(&s)
			got, err := Open(context.Background(), kp, "GITHUB_TOKEN", s)
			if !errors.Is(err, ErrDecrypt) || got != nil {
				t.Fatalf("Open = %q, %v; want nil, ErrDecrypt", got, err)
			}
		})
	}
}

// S3: a sealed value copied to another secret's record does not open.
func TestOpenRejectsMovedValue(t *testing.T) {
	kp := newTestProvider(t)
	s := mustSeal(t, kp, "GITHUB_TOKEN", 1)
	if _, err := Open(context.Background(), kp, "STRIPE_KEY", s); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Open under another name: err = %v, want ErrDecrypt", err)
	}
}

func TestSealOpenZeroDataKeys(t *testing.T) {
	kp := &spyProvider{KeyProvider: newTestProvider(t)}
	s := mustSeal(t, kp, "A", 1)
	if _, err := Open(context.Background(), kp, "A", s); err != nil {
		t.Fatal(err)
	}
	if len(kp.keys) != 2 {
		t.Fatalf("provider handed out %d keys, want 2", len(kp.keys))
	}
	for i, k := range kp.keys {
		if !bytes.Equal(k, make([]byte, DataKeySize)) {
			t.Fatalf("data key %d was not zeroed (S5)", i)
		}
	}
}

func TestSealOpenPassProviderErrors(t *testing.T) {
	boom := errors.New("kms unavailable")
	kp := &spyProvider{KeyProvider: newTestProvider(t)}
	s := mustSeal(t, kp, "A", 1)
	kp.err = boom

	if _, err := Seal(context.Background(), kp, "A", 1, testValue); !errors.Is(err, boom) {
		t.Fatalf("Seal err = %v, want %v", err, boom)
	}
	if _, err := Open(context.Background(), kp, "A", s); !errors.Is(err, boom) {
		t.Fatalf("Open err = %v, want %v", err, boom)
	}
}

func TestSealRejectsBadInput(t *testing.T) {
	kp := newTestProvider(t)
	ctx := context.Background()
	if _, err := Seal(ctx, kp, "lower", 1, testValue); !errors.Is(err, ErrInvalidName) {
		t.Errorf("bad name: err = %v, want ErrInvalidName", err)
	}
	if _, err := Seal(ctx, kp, "A", 0, testValue); err == nil {
		t.Error("version 0 was accepted")
	}
	if _, err := Seal(ctx, kp, "A", 1, nil); err == nil {
		t.Error("empty value was accepted")
	}
	if _, err := Open(ctx, kp, "A|1", Sealed{}); !errors.Is(err, ErrInvalidName) {
		t.Errorf("Open bad name: err = %v, want ErrInvalidName", err)
	}
}

func TestValidName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"A", true},
		{"GITHUB_TOKEN", true},
		{"K8S_TOKEN_2", true},
		{"A" + strings.Repeat("B", 63), true},
		{"A" + strings.Repeat("B", 64), false},
		{"", false},
		{"github_token", false},
		{"_TOKEN", false},
		{"1TOKEN", false},
		{"TOKEN-1", false},
		{"A|1", false},
		{"TOKEN ", false},
		{"TÖKEN", false},
	}
	for _, tt := range tests {
		if got := ValidName(tt.name); got != tt.want {
			t.Errorf("ValidName(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
