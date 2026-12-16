package vault

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func newTestProvider(t *testing.T) *LocalKeyProvider {
	t.Helper()
	p, err := NewLocalKeyProvider(bytes.Repeat([]byte{1}, DataKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLocalKeyProviderRoundTrip(t *testing.T) {
	p := newTestProvider(t)
	ctx := context.Background()
	encCtx := map[string]string{"app": "valet", "secret": "GITHUB_TOKEN"}

	plain, enc, err := p.GenerateDataKey(ctx, encCtx)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != DataKeySize {
		t.Fatalf("data key length = %d, want %d", len(plain), DataKeySize)
	}
	if bytes.Contains(enc, plain) {
		t.Fatal("encrypted data key contains the plaintext key")
	}

	got, err := p.Decrypt(ctx, enc, encCtx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("decrypted data key differs from the generated one")
	}
}

func TestLocalKeyProviderKeysAreUnique(t *testing.T) {
	p := newTestProvider(t)
	encCtx := map[string]string{"app": "valet", "secret": "A"}
	k1, e1, err := p.GenerateDataKey(context.Background(), encCtx)
	if err != nil {
		t.Fatal(err)
	}
	k2, e2, err := p.GenerateDataKey(context.Background(), encCtx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k1, k2) || bytes.Equal(e1, e2) {
		t.Fatal("two calls returned the same data key")
	}
}

// S3: a data key generated for one secret must not decrypt under another
// secret's encryption context.
func TestLocalKeyProviderRejectsOtherContext(t *testing.T) {
	p := newTestProvider(t)
	ctx := context.Background()
	_, enc, err := p.GenerateDataKey(ctx, map[string]string{"app": "valet", "secret": "GITHUB_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}

	others := []map[string]string{
		{"app": "valet", "secret": "STRIPE_KEY"},
		{"app": "valet"},
		{"app": "other", "secret": "GITHUB_TOKEN"},
		nil,
	}
	for _, other := range others {
		if _, err := p.Decrypt(ctx, enc, other); !errors.Is(err, ErrDecrypt) {
			t.Errorf("Decrypt with context %v: err = %v, want ErrDecrypt", other, err)
		}
	}
}

func TestLocalKeyProviderRejectsTampering(t *testing.T) {
	p := newTestProvider(t)
	ctx := context.Background()
	encCtx := map[string]string{"app": "valet", "secret": "A"}
	_, enc, err := p.GenerateDataKey(ctx, encCtx)
	if err != nil {
		t.Fatal(err)
	}

	for i := range enc {
		tampered := append([]byte(nil), enc...)
		tampered[i] ^= 0x01
		if _, err := p.Decrypt(ctx, tampered, encCtx); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flipping byte %d: err = %v, want ErrDecrypt", i, err)
		}
	}
	for _, short := range [][]byte{nil, {}, enc[:5], enc[:len(enc)-1]} {
		if _, err := p.Decrypt(ctx, short, encCtx); !errors.Is(err, ErrDecrypt) {
			t.Errorf("truncated input (%d bytes): err = %v, want ErrDecrypt", len(short), err)
		}
	}
}

func TestLocalKeyProviderRejectsOtherMasterKey(t *testing.T) {
	ctx := context.Background()
	encCtx := map[string]string{"app": "valet", "secret": "A"}
	_, enc, err := newTestProvider(t).GenerateDataKey(ctx, encCtx)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewLocalKeyProvider(bytes.Repeat([]byte{2}, DataKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Decrypt(ctx, enc, encCtx); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}

func TestNewLocalKeyProviderKeyLength(t *testing.T) {
	for _, n := range []int{0, 16, 24, 31, 33} {
		if _, err := NewLocalKeyProvider(make([]byte, n)); err == nil {
			t.Errorf("master key of %d bytes was accepted", n)
		}
	}
}

func TestEphemeralLocalKeyProvider(t *testing.T) {
	p, err := NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	encCtx := map[string]string{"app": "valet", "secret": "A"}
	plain, enc, err := p.GenerateDataKey(context.Background(), encCtx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Decrypt(context.Background(), enc, encCtx)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip failed: %v", err)
	}
}

func TestEncodeContextIsUnambiguous(t *testing.T) {
	a := encodeContext(map[string]string{"a": "bc"})
	b := encodeContext(map[string]string{"ab": "c"})
	if bytes.Equal(a, b) {
		t.Fatal(`{"a":"bc"} and {"ab":"c"} encode the same`)
	}
	x := encodeContext(map[string]string{"app": "valet", "secret": "A"})
	y := encodeContext(map[string]string{"secret": "A", "app": "valet"})
	if !bytes.Equal(x, y) {
		t.Fatal("encoding depends on map order")
	}
}

func TestZero(t *testing.T) {
	b := []byte("ghp_TESTONLY000000000000000000000000000")
	Zero(b)
	for i, c := range b {
		if c != 0 {
			t.Fatalf("byte %d not zeroed", i)
		}
	}
}
