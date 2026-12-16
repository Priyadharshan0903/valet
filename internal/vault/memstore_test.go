package vault

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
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

func TestMemStoreCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMemStore()

	if _, err := s.Get(ctx, "MISSING"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing: err = %v, want ErrNotFound", err)
	}
	if err := s.Delete(ctx, "MISSING"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing: err = %v, want ErrNotFound", err)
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
	if !reflect.DeepEqual(got, sampleRecord("GITHUB_TOKEN")) {
		t.Fatalf("Get returned %+v", got)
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

func TestMemStoreCopiesData(t *testing.T) {
	ctx := context.Background()
	s := NewMemStore()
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

func TestMemStoreHonoursCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := NewMemStore()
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
