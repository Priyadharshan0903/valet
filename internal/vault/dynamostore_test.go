package vault

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
)

// A Scan page stops at 1 MB, so four records of 390 KB need more than one.
func TestDynamoListFollowsPages(t *testing.T) {
	ctx := context.Background()
	db := dynamotest.Client(t)
	s := NewDynamoStore(db, dynamotest.Create(t, db, SecretsTable))

	const n = 4
	for i := range n {
		rec := sampleRecord(fmt.Sprintf("SECRET_%d", i))
		rec.Current.Ciphertext = bytes.Repeat([]byte{1}, 390<<10)
		if err := s.Put(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != n {
		t.Fatalf("List returned %d secrets, want %d", len(list), n)
	}
}

// S1: List must not even ask DynamoDB for sealed values.
func TestDynamoListNeverFetchesCiphertext(t *testing.T) {
	for _, attr := range []string{"ciphertext", "nonce", "encrypted_data_key", "previous_version"} {
		if strings.Contains(listProjection, attr) {
			t.Errorf("the List projection includes %s", attr)
		}
	}
}
