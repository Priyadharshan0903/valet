package clients

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
	"github.com/Priyadharshan0903/valet/internal/jwk"
	"github.com/Priyadharshan0903/valet/internal/table"
)

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func onBoth(t *testing.T, test func(t *testing.T, tbl *table.Table[Client])) {
	t.Run("memory", func(t *testing.T) { test(t, table.New[Client](nil, Table)) })
	t.Run("DynamoDB", func(t *testing.T) {
		db := dynamotest.Client(t)
		test(t, table.New[Client](db, dynamotest.Create(t, db, Table)))
	})
}

func TestRegistry(t *testing.T) {
	onBoth(t, func(t *testing.T, tbl *table.Table[Client]) {
		ctx := context.Background()
		now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		r := NewRegistry(tbl, func() time.Time { return now })
		key := newKey(t)

		c, err := r.Create(ctx, "laptop", key, Scope{Secrets: []string{"A"}, RateLimitPerMin: 60})
		if err != nil {
			t.Fatal(err)
		}
		if !c.Active() || c.TokenVersion != 1 || c.ID != jwk.ClientID(c.JKT) {
			t.Fatalf("created %+v", c)
		}
		if _, err := r.Create(ctx, "laptop", newKey(t), Scope{}); !errors.Is(err, ErrExists) {
			t.Errorf("same name: %v, want ErrExists", err)
		}
		if _, err := r.Create(ctx, "other", key, Scope{}); !errors.Is(err, ErrExists) {
			t.Errorf("same key: %v, want ErrExists", err)
		}

		if err := r.Seen(ctx, c); err != nil {
			t.Fatal(err)
		}
		if c, err = r.SetScope(ctx, c.ID, Scope{Secrets: []string{"B"}, RateLimitPerMin: 5}, allow); err != nil {
			t.Fatal(err)
		}
		if c, err = r.Get(ctx, c.ID); err != nil || c.Scope.Secrets[0] != "B" || !c.LastSeenAt.Equal(now) || !ed25519.PublicKey(c.PublicKey).Equal(key) {
			t.Fatalf("Get = %+v, %v", c, err)
		}

		if c, err = r.Revoke(ctx, c.ID); err != nil || c.Active() || c.TokenVersion != 2 {
			t.Fatalf("Revoke = %+v, %v", c, err)
		}
		// The name is free again, but the revoked key is not.
		if _, err := r.Create(ctx, "laptop", key, Scope{}); !errors.Is(err, ErrExists) {
			t.Errorf("a revoked key came back: %v", err)
		}
		if _, err := r.Create(ctx, "laptop", newKey(t), Scope{}); err != nil {
			t.Errorf("a new client with the old name: %v", err)
		}
		if _, err := r.Revoke(ctx, "cli_missing"); !errors.Is(err, ErrNotFound) {
			t.Errorf("Revoke missing: %v, want ErrNotFound", err)
		}
		if all, err := r.List(ctx); err != nil || len(all) != 2 {
			t.Errorf("List = %d clients, %v; want 2", len(all), err)
		}
	})
}

func TestScopeChecked(t *testing.T) {
	for name, tt := range map[string]struct {
		scope Scope
		ok    bool
	}{
		"default rate limit": {Scope{Secrets: []string{"A"}}, true},
		"routes":             {Scope{Routes: []string{"GET /user"}}, true},
		"bad secret name":    {Scope{Secrets: []string{"a"}}, false},
		"reserved secret":    {Scope{Secrets: []string{"VALET_SIGNING_KEY"}}, false},
		"bad route":          {Scope{Routes: []string{"/user"}}, false},
		"negative limit":     {Scope{RateLimitPerMin: -1}, false},
		"huge limit":         {Scope{RateLimitPerMin: MaxRateLimit + 1}, false},
	} {
		got, err := tt.scope.Checked()
		if (err == nil) != tt.ok || (tt.ok && got.RateLimitPerMin != DefaultRateLimit) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestValidName(t *testing.T) {
	for name, ok := range map[string]bool{
		"laptop": true, "claude-code-2": true, "a": false, "Laptop": false, "../x": false, "a/b": false, "-a": false, ".key": false, "a b": false, "": false,
	} {
		if ValidName(name) != ok {
			t.Errorf("ValidName(%q) = %v", name, !ok)
		}
	}
}

func allow() error { return nil }

func TestWideningIsAskedFor(t *testing.T) {
	old := Scope{Secrets: []string{"A", "B"}, Routes: []string{"GET /user", "GET /repos/*"}, RateLimitPerMin: 60}
	open := Scope{Secrets: []string{"A"}, RateLimitPerMin: 60}
	for name, tt := range map[string]struct {
		from, to Scope
		want     bool
	}{
		"the same":                     {old, old, false},
		"fewer secrets":                {old, Scope{Secrets: []string{"A"}, Routes: old.Routes, RateLimitPerMin: 60}, false},
		"fewer routes":                 {old, Scope{Secrets: old.Secrets, Routes: old.Routes[:1], RateLimitPerMin: 60}, false},
		"a lower limit":                {old, Scope{Secrets: old.Secrets, Routes: old.Routes, RateLimitPerMin: 5}, false},
		"routes where there were none": {open, Scope{Secrets: []string{"A"}, Routes: []string{"GET /user"}, RateLimitPerMin: 60}, false},
		"another secret":               {old, Scope{Secrets: []string{"A", "C"}, Routes: old.Routes, RateLimitPerMin: 60}, true},
		"another route":                {old, Scope{Secrets: old.Secrets, Routes: []string{"DELETE /user"}, RateLimitPerMin: 60}, true},
		"no routes means every route":  {old, Scope{Secrets: old.Secrets, RateLimitPerMin: 60}, true},
		"a higher limit":               {old, Scope{Secrets: old.Secrets, Routes: old.Routes, RateLimitPerMin: 61}, true},
	} {
		r := NewRegistry(table.New[Client](nil, Table), time.Now)
		pub, _, _ := ed25519.GenerateKey(nil)
		c, err := r.Create(context.Background(), "a", pub, tt.from)
		if err != nil {
			t.Fatal(err)
		}
		no := errors.New("no passkey")
		_, err = r.SetScope(context.Background(), c.ID, tt.to, func() error { return no })
		if errors.Is(err, no) != tt.want || err != nil && !tt.want {
			t.Errorf("%s: err = %v, want asked = %v", name, err, tt.want)
		}
		if got, _ := r.Get(context.Background(), c.ID); tt.want && got.Revision != 1 {
			t.Errorf("%s: the scope was saved anyway", name)
		}
	}
}
