package vault

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newSecrets(t *testing.T, store SecretStore) (*Secrets, *fakeClock) {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)}
	return NewSecrets(newTestProvider(t), store, clock.now), clock
}

func githubPolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := Policy{AllowedHosts: []string{"api.github.com"}}.Checked()
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestSecretsRotation(t *testing.T) { testStores(t, testRotation) }

func testRotation(t *testing.T, store SecretStore) {
	ctx := context.Background()
	s, clock := newSecrets(t, store)
	v1, v2 := []byte("ghp_TESTONLY1111"), []byte("ghp_TESTONLY2222")

	meta, created, err := s.Set(ctx, "GITHUB_TOKEN", v1, githubPolicy(t), AnyRevision)
	if err != nil || !created {
		t.Fatalf("Set: created = %v, err = %v", created, err)
	}
	if meta.Version != 1 || meta.Fingerprint != "1111" || !meta.RotatedAt.IsZero() {
		t.Fatalf("new secret = %+v", meta)
	}

	clock.t = clock.t.Add(time.Hour)
	meta, created, err = s.Set(ctx, "GITHUB_TOKEN", v2, nil, AnyRevision)
	if err != nil || created {
		t.Fatalf("rotate: created = %v, err = %v", created, err)
	}
	if meta.Version != 2 || meta.Fingerprint != "2222" || !meta.RotatedAt.Equal(clock.t) {
		t.Fatalf("rotated secret = %+v", meta)
	}
	if len(meta.Policy.AllowedHosts) != 1 {
		t.Fatal("rotating without a policy lost the old policy")
	}

	// Both versions open until 24 h have passed.
	rec, err := s.load(ctx, "GITHUB_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Previous == nil {
		t.Fatal("the previous version is missing right after a rotation")
	}
	for _, v := range []struct {
		sealed Sealed
		want   []byte
	}{{rec.Current, v2}, {*rec.Previous, v1}} {
		got, err := Open(ctx, s.keys, "GITHUB_TOKEN", v.sealed)
		if err != nil || !bytes.Equal(got, v.want) {
			t.Fatalf("version %d does not open to its own value: %v", v.sealed.Version, err)
		}
	}

	clock.t = clock.t.Add(PreviousTTL - time.Second)
	if rec, err = s.load(ctx, "GITHUB_TOKEN"); err != nil || rec.Previous == nil {
		t.Fatalf("the previous version was dropped before 24 h (err %v)", err)
	}
	clock.t = clock.t.Add(time.Second)
	if _, err = s.load(ctx, "GITHUB_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if rec, err = store.Get(ctx, "GITHUB_TOKEN"); err != nil || rec.Previous != nil {
		t.Fatalf("the previous version is still stored after 24 h (err %v)", err)
	}

	// The record load returned can still be changed and saved.
	if _, err := s.SetPolicy(ctx, "GITHUB_TOKEN", *githubPolicy(t), AnyRevision); err != nil {
		t.Fatal(err)
	}
}

func TestSecretsSetRefusesBadInput(t *testing.T) {
	ctx := context.Background()
	s, _ := newSecrets(t, NewMemStore())
	if _, _, err := s.Set(ctx, "A", []byte("value"), nil, AnyRevision); !errors.Is(err, ErrPolicyRequired) {
		t.Errorf("new secret without a policy: err = %v", err)
	}
	if _, _, err := s.Set(ctx, "A", make([]byte, MaxValueSize+1), githubPolicy(t), AnyRevision); !errors.Is(err, ErrValueTooLarge) {
		t.Errorf("large value: err = %v", err)
	}
	if _, _, err := s.Set(ctx, "A", nil, githubPolicy(t), AnyRevision); err == nil {
		t.Error("an empty value was accepted")
	}
	if _, err := s.SetPolicy(ctx, "MISSING", *githubPolicy(t), AnyRevision); !errors.Is(err, ErrNotFound) {
		t.Errorf("policy of a missing secret: err = %v", err)
	}
}

func TestFingerprint(t *testing.T) {
	tests := []struct{ value, want string }{
		{"short", ""},
		{"12345678901", ""},
		{"123456789012", "9012"},
		{"TESTONLY-naïveté", "veté"},
	}
	for _, tt := range tests {
		if got := fingerprint([]byte(tt.value)); got != tt.want {
			t.Errorf("fingerprint(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}
}

func TestPolicyChecked(t *testing.T) {
	ok := func(change func(*Policy)) Policy {
		p := Policy{AllowedHosts: []string{"api.github.com"}}
		change(&p)
		return p
	}
	tests := []struct {
		name    string
		policy  Policy
		wantErr string
	}{
		{"one host", ok(func(*Policy) {}), ""},
		{"routes", ok(func(p *Policy) { p.AllowedRoutes = []string{"GET /user/repos", "POST /repos/*/issues", "GET /"} }), ""},
		{"compare route with dots", ok(func(p *Policy) { p.AllowedRoutes = []string{"GET /compare/main...dev"} }), ""},
		{"all locations", ok(func(p *Policy) { p.AllowedIn = []string{"headers", "query", "body"} }), ""},
		{"no host", Policy{}, "at least one"},
		{"wildcard host", Policy{AllowedHosts: []string{"*.github.com"}}, "exact lowercase name"},
		{"upper case host", Policy{AllowedHosts: []string{"API.github.com"}}, "exact lowercase name"},
		{"host with scheme", Policy{AllowedHosts: []string{"https://api.github.com"}}, "exact lowercase name"},
		{"host with port", Policy{AllowedHosts: []string{"api.github.com:443"}}, "exact lowercase name"},
		{"host with path", Policy{AllowedHosts: []string{"api.github.com/user"}}, "exact lowercase name"},
		{"IPv4 host", Policy{AllowedHosts: []string{"169.254.169.254"}}, "exact lowercase name"},
		{"IPv6 host", Policy{AllowedHosts: []string{"::1"}}, "exact lowercase name"},
		{"decimal IP host", Policy{AllowedHosts: []string{"2852039166"}}, "exact lowercase name"},
		{"single label host", Policy{AllowedHosts: []string{"localhost"}}, "exact lowercase name"},
		{"host with trailing dot", Policy{AllowedHosts: []string{"api.github.com."}}, "exact lowercase name"},
		{"unknown location", ok(func(p *Policy) { p.AllowedIn = []string{"path"} }), "headers, query or body"},
		{"route without a method", ok(func(p *Policy) { p.AllowedRoutes = []string{"/user"} }), "must look like"},
		{"route with a query", ok(func(p *Policy) { p.AllowedRoutes = []string{"GET /user?x=1"} }), "must look like"},
		{"route with ..", ok(func(p *Policy) { p.AllowedRoutes = []string{"GET /user/../admin"} }), "segment"},
		{"route with //", ok(func(p *Policy) { p.AllowedRoutes = []string{"GET /user//repos"} }), "segment"},
		{"route with encoded slash", ok(func(p *Policy) { p.ApprovalRoutes = []string{"GET /user%2Frepos"} }), "segment"},
		{"route with partial wildcard", ok(func(p *Policy) { p.AllowedRoutes = []string{"GET /user/re*"} }), "whole path segment"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.policy.Checked()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if len(got.AllowedIn) == 0 {
					t.Fatal("allowed_in has no default")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// A change that is based on an older look at the secret must not undo what
// happened since.
func TestSecretsRevision(t *testing.T) {
	ctx := context.Background()
	s, clock := newSecrets(t, NewMemStore())
	value := []byte("ghp_TESTONLY0001")
	seen, _, err := s.Set(ctx, "A", value, githubPolicy(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Set(ctx, "A", value, githubPolicy(t), 0); !errors.Is(err, ErrExists) {
		t.Errorf("creating a secret that exists: err = %v, want ErrExists", err)
	}

	now, err := s.SetPolicy(ctx, "A", *githubPolicy(t), seen.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Set(ctx, "A", value, githubPolicy(t), seen.Revision); !errors.Is(err, ErrConflict) {
		t.Errorf("rotating with an old revision: err = %v, want ErrConflict", err)
	}
	if _, err := s.SetPolicy(ctx, "A", *githubPolicy(t), seen.Revision); !errors.Is(err, ErrConflict) {
		t.Errorf("changing the policy with an old revision: err = %v, want ErrConflict", err)
	}
	if list, err := s.List(ctx); err != nil || list[0].Revision != now.Revision {
		t.Errorf("List says %+v, want revision %d (err %v)", list, now.Revision, err)
	}
	if _, _, err := s.Set(ctx, "A", value, nil, now.Revision); err != nil {
		t.Errorf("rotating with the current revision: %v", err)
	}
	if _, _, err := s.Set(ctx, "B", value, githubPolicy(t), 1); !errors.Is(err, ErrConflict) {
		t.Errorf("rotating a secret that is gone: err = %v, want ErrConflict", err)
	}

	// The same name again is another secret, and an old page must not change it.
	if err := s.Delete(ctx, "A"); err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(time.Minute)
	if _, _, err := s.Set(ctx, "A", value, githubPolicy(t), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetPolicy(ctx, "A", *githubPolicy(t), seen.Revision); !errors.Is(err, ErrConflict) {
		t.Errorf("changing the policy of a secret that was created again: err = %v, want ErrConflict", err)
	}
}

// Dropping the previous version after 24 h is not a change by someone else, so it
// must not make the owner's next change fail.
func TestSecretsChangeADayAfterARotation(t *testing.T) {
	value := []byte("ghp_TESTONLY0001")
	for what, change := range map[string]func(*Secrets, int) error{
		"rotate": func(s *Secrets, revision int) error {
			_, _, err := s.Set(context.Background(), "A", value, githubPolicy(t), revision)
			return err
		},
		"policy": func(s *Secrets, revision int) error {
			_, err := s.SetPolicy(context.Background(), "A", *githubPolicy(t), revision)
			return err
		},
	} {
		// A request can use the secret after the owner has loaded the page.
		for _, used := range []bool{false, true} {
			testStores(t, func(t *testing.T, store SecretStore) {
				ctx := context.Background()
				s, clock := newSecrets(t, store)
				for range 2 {
					if _, _, err := s.Set(ctx, "A", value, githubPolicy(t), AnyRevision); err != nil {
						t.Fatal(err)
					}
				}
				clock.t = clock.t.Add(PreviousTTL)
				list, err := s.List(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if used {
					if rec, err := s.load(ctx, "A"); err != nil || rec.Previous != nil {
						t.Fatalf("load: previous version %v, err %v", rec.Previous != nil, err)
					}
				}
				if err := change(s, list[0].Revision); err != nil {
					t.Fatalf("%s, used %v: nobody else changed the secret, but: %v", what, used, err)
				}
				rec, err := store.Get(ctx, "A")
				if err != nil {
					t.Fatal(err)
				}
				if what == "policy" && rec.Previous != nil {
					t.Error("the previous version is still stored after 24 h")
				}
			})
		}
	}
}

// Requests that arrive together after 24 h all want to drop the previous version.
// One of them does it, and none of them may fail.
func TestSecretsDropThePreviousVersionTogether(t *testing.T) {
	testStores(t, func(t *testing.T, store SecretStore) {
		ctx := context.Background()
		s, clock := newSecrets(t, store)
		for range 2 {
			if _, _, err := s.Set(ctx, "A", []byte("ghp_TESTONLY0001"), githubPolicy(t), AnyRevision); err != nil {
				t.Fatal(err)
			}
		}
		clock.t = clock.t.Add(PreviousTTL)
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if rec, err := s.load(ctx, "A"); err != nil || rec.Previous != nil {
					t.Errorf("load: previous version %v, err %v", rec.Previous != nil, err)
				}
			})
		}
		wg.Wait()
	})
}
