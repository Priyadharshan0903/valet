package vault

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const testKeyID = "alias/valet-test"

// fakeKMS answers like AWS KMS, with LocalKeyProvider doing the crypto. It
// records each encryption context it was given.
type fakeKMS struct {
	keys     *LocalKeyProvider
	contexts []map[string]string
	err      error
}

func (f *fakeKMS) GenerateDataKey(ctx context.Context, in *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	f.contexts = append(f.contexts, in.EncryptionContext)
	if f.err != nil {
		return nil, f.err
	}
	if aws.ToString(in.KeyId) != testKeyID || in.KeySpec != types.DataKeySpecAes256 {
		return nil, errors.New("unexpected key ID or key spec")
	}
	plain, enc, err := f.keys.GenerateDataKey(ctx, in.EncryptionContext)
	return &kms.GenerateDataKeyOutput{Plaintext: plain, CiphertextBlob: enc}, err
}

func (f *fakeKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.contexts = append(f.contexts, in.EncryptionContext)
	if f.err != nil {
		return nil, f.err
	}
	if aws.ToString(in.KeyId) != testKeyID {
		return nil, &types.IncorrectKeyException{}
	}
	plain, err := f.keys.Decrypt(ctx, in.CiphertextBlob, in.EncryptionContext)
	if err != nil {
		return nil, &types.InvalidCiphertextException{}
	}
	return &kms.DecryptOutput{Plaintext: plain}, nil
}

func newKMSProvider(t *testing.T) (*KMSKeyProvider, *fakeKMS) {
	t.Helper()
	fake := &fakeKMS{keys: newTestProvider(t)}
	p, err := NewKMSKeyProvider(fake, testKeyID)
	if err != nil {
		t.Fatal(err)
	}
	return p, fake
}

// S3: the encryption context goes to KMS on every call.
func TestKMSSealAndOpenPassTheEncryptionContext(t *testing.T) {
	ctx := context.Background()
	p, fake := newKMSProvider(t)
	value := []byte("ghp_TESTONLY000000000000000000000000000")

	sealed, err := Seal(ctx, p, "GITHUB_TOKEN", 1, value)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(ctx, p, "GITHUB_TOKEN", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, value) {
		t.Fatal("Open returned a different value")
	}

	want := map[string]string{"app": "valet", "secret": "GITHUB_TOKEN"}
	if len(fake.contexts) != 2 {
		t.Fatalf("KMS was called %d times, want 2", len(fake.contexts))
	}
	for i, c := range fake.contexts {
		if !maps.Equal(c, want) {
			t.Errorf("call %d: encryption context = %v, want %v", i, c, want)
		}
	}
}

func TestKMSDecryptRefusesTamperedOrMovedKeys(t *testing.T) {
	ctx := context.Background()
	p, _ := newKMSProvider(t)
	sealed, err := Seal(ctx, p, "GITHUB_TOKEN", 1, []byte("fake-value"))
	if err != nil {
		t.Fatal(err)
	}
	otherKey := &KMSKeyProvider{client: p.client, keyID: "alias/other"}
	tampered := sealed.clone()
	tampered.EncryptedDataKey[20] ^= 1

	tests := []struct {
		name   string
		kp     KeyProvider
		secret string
		sealed Sealed
	}{
		{"moved to another name", p, "STRIPE_KEY", sealed},
		{"tampered data key", p, "GITHUB_TOKEN", tampered},
		{"another KMS key", otherKey, "GITHUB_TOKEN", sealed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Open(ctx, tt.kp, tt.secret, tt.sealed); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("err = %v, want ErrDecrypt", err)
			}
		})
	}
}

// An outage must not look like tampering, and must not look like success.
func TestKMSWrapsOtherErrors(t *testing.T) {
	ctx := context.Background()
	p, fake := newKMSProvider(t)
	fake.err = &types.KMSInternalException{Message: aws.String("try again")}

	_, _, genErr := p.GenerateDataKey(ctx, nil)
	_, decErr := p.Decrypt(ctx, []byte("x"), nil)
	for _, err := range []error{genErr, decErr} {
		if _, ok := errors.AsType[*types.KMSInternalException](err); !ok || errors.Is(err, ErrDecrypt) {
			t.Errorf("err = %v, want the wrapped KMS error", err)
		}
	}
}

func TestKMSNeedsAKeyID(t *testing.T) {
	if _, err := NewKMSKeyProvider(&fakeKMS{}, ""); err == nil {
		t.Fatal("an empty key ID was accepted")
	}
}
