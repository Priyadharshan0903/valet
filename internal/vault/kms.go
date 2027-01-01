package vault

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// KMSClient is the part of *kms.Client that Valet uses, so tests can use a
// fake and the IAM role needs no other permission.
type KMSClient interface {
	GenerateDataKey(context.Context, *kms.GenerateDataKeyInput, ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error)
	Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// KMSKeyProvider gets data keys from one AWS KMS key. KMS binds each data key
// to its encryption context, so it fails to decrypt under another one (S3).
type KMSKeyProvider struct {
	client KMSClient
	keyID  string
}

var _ KeyProvider = (*KMSKeyProvider)(nil)

func NewKMSKeyProvider(client KMSClient, keyID string) (*KMSKeyProvider, error) {
	if keyID == "" {
		return nil, errors.New("vault: KMS key ID is empty")
	}
	return &KMSKeyProvider{client: client, keyID: keyID}, nil
}

func (p *KMSKeyProvider) GenerateDataKey(ctx context.Context, encCtx map[string]string) (plaintext, encrypted []byte, err error) {
	out, err := p.client.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
		KeyId:             aws.String(p.keyID),
		KeySpec:           types.DataKeySpecAes256,
		EncryptionContext: encCtx,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("vault: kms generate data key: %w", err)
	}
	return out.Plaintext, out.CiphertextBlob, nil
}

// Decrypt names the key it expects, so a data key made by any other KMS key
// is refused, even if this identity could use that key.
func (p *KMSKeyProvider) Decrypt(ctx context.Context, encrypted []byte, encCtx map[string]string) ([]byte, error) {
	out, err := p.client.Decrypt(ctx, &kms.DecryptInput{
		KeyId:             aws.String(p.keyID),
		CiphertextBlob:    encrypted,
		EncryptionContext: encCtx,
	})
	// KMS reports a tampered key and a wrong context the same way.
	if _, bad := errors.AsType[*types.InvalidCiphertextException](err); bad {
		return nil, ErrDecrypt
	}
	if _, bad := errors.AsType[*types.IncorrectKeyException](err); bad {
		return nil, ErrDecrypt
	}
	if err != nil {
		return nil, fmt.Errorf("vault: kms decrypt: %w", err)
	}
	return out.Plaintext, nil
}
