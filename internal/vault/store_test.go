package vault

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
)

func sampleRecord(name string) SecretRecord {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	return SecretRecord{
		Name: name,
		Current: Sealed{
			Ciphertext:       []byte("ciphertext"),
			Nonce:            make([]byte, 12),
			EncryptedDataKey: []byte("encrypted-key"),
			Version:          1,
		},
		Fingerprint: "0000",
		Policy: Policy{
			AllowedHosts: []string{"api.github.com"},
			AllowedIn:    []string{"headers"},
		},
		CreatedAt: now,
		RotatedAt: now,
	}
}

// testStores runs the same test against every SecretStore, so the in-memory
// store used in dev behaves like DynamoDB.
func testStores(t *testing.T, test func(t *testing.T, s SecretStore)) {
	t.Run("MemStore", func(t *testing.T) { test(t, NewMemStore()) })
	t.Run("DynamoStore", func(t *testing.T) {
		db := dynamotest.Client(t)
		test(t, NewDynamoStore(db, dynamotest.Create(t, db, SecretsTable)))
	})
}

func TestStoreCRUD(t *testing.T) { testStores(t, testCRUD) }

func testCRUD(t *testing.T, s SecretStore) {
	ctx := context.Background()

	for _, name := range []string{"MISSING", ""} {
		if _, err := s.Get(ctx, name); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get %q: err = %v, want ErrNotFound", name, err)
		}
		if err := s.Delete(ctx, name); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Delete %q: err = %v, want ErrNotFound", name, err)
		}
	}
	if err := s.Put(ctx, SecretRecord{}); err == nil {
		t.Fatal("Put with empty name was accepted")
	}

	for _, n := range []string{"STRIPE_KEY", "GITHUB_TOKEN"} {
		if err := s.Put(ctx, sampleRecord(n)); err != nil {
			t.Fatal(err)
		}
	}

	got, err := s.Get(ctx, "GITHUB_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	want := sampleRecord("GITHUB_TOKEN")
	want.Revision = want.nextRevision()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Get returned %+v, want %+v", got, want)
	}

	list, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "GITHUB_TOKEN" || list[1].Name != "STRIPE_KEY" {
		t.Fatalf("List = %+v, want 2 entries sorted by name", list)
	}
	if list[0].Version != 1 || list[0].Fingerprint != "0000" {
		t.Fatalf("List meta = %+v", list[0])
	}

	if err := s.Delete(ctx, "GITHUB_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "GITHUB_TOKEN"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete: err = %v, want ErrNotFound", err)
	}
}

func TestStoreRoundTripsEveryField(t *testing.T) { testStores(t, testEveryField) }

func testEveryField(t *testing.T, s SecretStore) {
	ctx := context.Background()
	want := sampleRecord("GITHUB_TOKEN")
	want.Current.Version = 2
	want.Previous = &Sealed{Ciphertext: []byte("old"), Nonce: make([]byte, 12), EncryptedDataKey: []byte("old-key"), Version: 1}
	want.Policy = Policy{
		AllowedHosts:   []string{"api.github.com", "uploads.github.com"},
		AllowedRoutes:  []string{"GET /user/repos"},
		AllowedIn:      []string{"headers", "query"},
		ApprovalRoutes: []string{"DELETE /repos/*/*"},
	}
	want.RotatedAt = want.CreatedAt.Add(time.Hour)
	want.LastUsedAt = want.CreatedAt.Add(2*time.Hour + 3*time.Nanosecond)
	if err := s.Put(ctx, want); err != nil {
		t.Fatal(err)
	}

	want.Revision = want.nextRevision()

	got, err := s.Get(ctx, want.Name)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Get returned %+v, want %+v", got, want)
	}
	list, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(list, []SecretMeta{want.Meta()}) {
		t.Errorf("List returned %+v, want %+v", list, want.Meta())
	}
}

func TestStorePutDetectsConflicts(t *testing.T) { testStores(t, testConflicts) }

func testConflicts(t *testing.T, s SecretStore) {
	ctx := context.Background()
	if err := s.Put(ctx, sampleRecord("A")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, sampleRecord("A")); !errors.Is(err, ErrConflict) {
		t.Errorf("creating a secret that exists: err = %v, want ErrConflict", err)
	}

	first, err := s.Get(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	second := first.clone()
	if err := s.Put(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, second); !errors.Is(err, ErrConflict) {
		t.Errorf("saving over a newer change: err = %v, want ErrConflict", err)
	}

	// A change that lands after a delete must not bring the secret back.
	if second, err = s.Get(ctx, "A"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "A"); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, second); !errors.Is(err, ErrConflict) {
		t.Errorf("saving a deleted secret: err = %v, want ErrConflict", err)
	}

	// And it must not replace a new secret with the same name, however often that changed.
	again := sampleRecord("A")
	again.CreatedAt = again.CreatedAt.Add(time.Second)
	for range 3 {
		if err := s.Put(ctx, again); err != nil {
			t.Fatal(err)
		}
		again.Revision = again.nextRevision()
		if err := s.Put(ctx, second); !errors.Is(err, ErrConflict) {
			t.Errorf("saving over a secret that was created again: err = %v, want ErrConflict", err)
		}
	}
}

func TestStoreDropPrevious(t *testing.T) { testStores(t, testDropPrevious) }

func testDropPrevious(t *testing.T, s SecretStore) {
	ctx := context.Background()
	rec := sampleRecord("A")
	rec.Previous = &Sealed{Ciphertext: []byte("old"), Nonce: make([]byte, 12), EncryptedDataKey: []byte("old key"), Version: 1}
	if err := s.Put(ctx, rec); err != nil {
		t.Fatal(err)
	}
	rec.Revision = rec.nextRevision()
	for _, tt := range []struct {
		name      string
		rotatedAt time.Time
		dropped   bool
	}{
		{"A", rec.RotatedAt.Add(-time.Hour), false}, // rotated again since
		{"MISSING", rec.RotatedAt, false},
		{"A", rec.RotatedAt, true},
	} {
		if err := s.DropPrevious(ctx, tt.name, tt.rotatedAt); err != nil {
			t.Fatal(err)
		}
		if tt.dropped {
			rec.Previous = nil
		}
		if got, err := s.Get(ctx, "A"); err != nil || !reflect.DeepEqual(got, rec) {
			t.Errorf("after %+v: got %+v, want %+v (err %v)", tt, got, rec, err)
		}
	}
	if list, err := s.List(ctx); err != nil || len(list) != 1 {
		t.Errorf("dropping the version of a missing secret left %+v (err %v)", list, err)
	}
}

func TestStoreTouch(t *testing.T) { testStores(t, testTouch) }

func testTouch(t *testing.T, s SecretStore) {
	ctx := context.Background()
	usedAt := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := s.Touch(ctx, "A", usedAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Touch missing: err = %v, want ErrNotFound", err)
	}
	if err := s.Put(ctx, sampleRecord("A")); err != nil {
		t.Fatal(err)
	}
	want, err := s.Get(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Touch(ctx, "A", usedAt); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	want.LastUsedAt = usedAt
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after Touch: %+v, want only LastUsedAt to change: %+v", got, want)
	}
}

func TestStoreCopiesData(t *testing.T) { testStores(t, testCopiesData) }

func testCopiesData(t *testing.T, s SecretStore) {
	ctx := context.Background()
	rec := sampleRecord("A")
	prev := rec.Current
	rec.Previous = &prev
	if err := s.Put(ctx, rec); err != nil {
		t.Fatal(err)
	}

	// Mutating the caller's record after Put must not change the store.
	rec.Current.Ciphertext[0] = 'X'
	rec.Previous.EncryptedDataKey[0] = 'X'
	rec.Policy.AllowedHosts[0] = "evil.example"

	got, err := s.Get(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	if got.Current.Ciphertext[0] == 'X' || got.Previous.EncryptedDataKey[0] == 'X' || got.Policy.AllowedHosts[0] == "evil.example" {
		t.Fatal("store shares memory with the record passed to Put")
	}

	// Mutating a record returned by Get must not change the store either.
	got.Current.Nonce[0] = 0xFF
	got.Policy.AllowedIn[0] = "body"
	again, err := s.Get(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	if again.Current.Nonce[0] == 0xFF || again.Policy.AllowedIn[0] == "body" {
		t.Fatal("store shares memory with the record returned by Get")
	}

	list, err := s.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %d items, err %v; want 1 item", len(list), err)
	}
	list[0].Policy.AllowedHosts[0] = "evil.example"
	if again, err = s.Get(ctx, "A"); err != nil {
		t.Fatal(err)
	}
	if again.Policy.AllowedHosts[0] == "evil.example" {
		t.Fatal("store shares memory with the metadata returned by List")
	}
}

func TestStoreHonoursCancelledContext(t *testing.T) { testStores(t, testCancelledContext) }

func testCancelledContext(t *testing.T, s SecretStore) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Put(ctx, sampleRecord("A")); !errors.Is(err, context.Canceled) {
		t.Errorf("Put: err = %v", err)
	}
	if _, err := s.Get(ctx, "A"); !errors.Is(err, context.Canceled) {
		t.Errorf("Get: err = %v", err)
	}
	if _, err := s.List(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("List: err = %v", err)
	}
	if err := s.Delete(ctx, "A"); !errors.Is(err, context.Canceled) {
		t.Errorf("Delete: err = %v", err)
	}
}

// S1 (structural): the public metadata type must not be able to carry
// ciphertext, keys or values. Any []byte field, or a field named like a
// value, fails this test.
func TestSecretMetaHasNoValueFields(t *testing.T) {
	typ := reflect.TypeFor[SecretMeta]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8 {
			t.Errorf("SecretMeta.%s is a []byte", f.Name)
		}
		switch f.Name {
		case "Value", "Ciphertext", "Nonce", "EncryptedDataKey", "Current", "Previous":
			t.Errorf("SecretMeta has a %s field", f.Name)
		}
	}
}
