// Package clients keeps the registered callers of /v1: their public key, their
// scope and whether they are still allowed in.
package clients

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/jwk"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// Table is valet_clients (PLAN.md section 4).
var Table = dynamo.Table{Name: "valet_clients", Key: "client_id"}

const (
	StatusActive   = "active"
	StatusDisabled = "disabled"

	DefaultRateLimit = 60
	MaxRateLimit     = 6000

	seenAtPrecision = time.Minute
)

var (
	ErrNotFound = errors.New("clients: client not found")
	ErrExists   = errors.New("clients: this name or key is already registered")
	ErrConflict = table.ErrConflict
)

// The name is also a file name on the owner's machine. The dashboard uses the
// same pattern.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

func ValidName(name string) bool { return nameRE.MatchString(name) }

// Scope limits what a client may use. Empty Routes means no extra limit.
type Scope struct {
	Secrets         []string `dynamodbav:"secrets"`
	Routes          []string `dynamodbav:"routes"`
	RateLimitPerMin int      `dynamodbav:"rate_limit_per_min"`
}

// Client is one registered caller. It holds no secret: the private key never
// leaves the caller's machine.
type Client struct {
	table.Row
	ID           string    `dynamodbav:"client_id"`
	Name         string    `dynamodbav:"name"`
	PublicKey    []byte    `dynamodbav:"public_key"` // Ed25519
	JKT          string    `dynamodbav:"jkt"`        // RFC 7638 thumbprint of PublicKey
	Scope        Scope     `dynamodbav:"scope"`
	Status       string    `dynamodbav:"status"`
	TokenVersion int       `dynamodbav:"token_version"`
	CreatedAt    time.Time `dynamodbav:"created_at"`
	LastSeenAt   time.Time `dynamodbav:"last_seen_at"`
}

func (c Client) Active() bool { return c.Status == StatusActive }

// Checked fills in defaults, or says what is wrong with a scope.
func (s Scope) Checked() (Scope, error) {
	s.Secrets, s.Routes = slices.Clone(s.Secrets), slices.Clone(s.Routes)
	if s.RateLimitPerMin == 0 {
		s.RateLimitPerMin = DefaultRateLimit
	}
	if s.RateLimitPerMin < 1 || s.RateLimitPerMin > MaxRateLimit {
		return Scope{}, fmt.Errorf("the rate limit must be between 1 and %d per minute", MaxRateLimit)
	}
	for _, n := range s.Secrets {
		if !vault.ValidName(n) || strings.HasPrefix(n, "VALET_") {
			return Scope{}, fmt.Errorf("%q is not a valid secret name", n)
		}
	}
	for _, r := range s.Routes {
		if err := vault.CheckRoute(r); err != nil {
			return Scope{}, err
		}
	}
	return s, nil
}

// Registry stores clients.
type Registry struct {
	table *table.Table[Client]
	now   func() time.Time
}

func NewRegistry(t *table.Table[Client], now func() time.Time) *Registry {
	return &Registry{table: t, now: now}
}

// Create registers a public key. scope must be Checked. Two active clients
// cannot share a name, because "client revoke NAME" must be unambiguous.
func (r *Registry) Create(ctx context.Context, name string, key ed25519.PublicKey, scope Scope) (Client, error) {
	all, err := r.List(ctx)
	if err != nil {
		return Client{}, err
	}
	if slices.ContainsFunc(all, func(c Client) bool { return c.Active() && c.Name == name }) {
		return Client{}, ErrExists
	}
	jkt := jwk.Thumbprint(key)
	c := Client{
		ID: jwk.ClientID(jkt), Name: name, PublicKey: key, JKT: jkt, Scope: scope,
		Status: StatusActive, TokenVersion: 1, CreatedAt: r.now(),
	}
	if err := r.table.Put(ctx, c); errors.Is(err, table.ErrConflict) {
		return Client{}, ErrExists
	} else if err != nil {
		return Client{}, err
	}
	return c, nil
}

func (r *Registry) Get(ctx context.Context, id string) (Client, error) {
	c, err := r.table.Get(ctx, id)
	if errors.Is(err, table.ErrNotFound) {
		return Client{}, ErrNotFound
	}
	return c, err
}

// List returns all clients, newest first.
func (r *Registry) List(ctx context.Context) ([]Client, error) {
	all, err := r.table.Scan(ctx)
	slices.SortFunc(all, func(a, b Client) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return all, err
}

// Widens reports whether next allows anything that s does not. An empty list of
// routes means every route, so clearing the list widens. When in doubt, such as
// with a route that an old wildcard may cover, it says yes.
func (s Scope) Widens(next Scope) bool {
	added := func(old, new []string) bool {
		return slices.ContainsFunc(new, func(v string) bool { return !slices.Contains(old, v) })
	}
	return added(s.Secrets, next.Secrets) || next.RateLimitPerMin > s.RateLimitPerMin ||
		len(s.Routes) > 0 && (len(next.Routes) == 0 || added(s.Routes, next.Routes))
}

// SetScope replaces the scope. scope must be Checked. allowWider is asked before
// a change that widens it, and its error stops the change.
func (r *Registry) SetScope(ctx context.Context, id string, scope Scope, allowWider func() error) (Client, error) {
	return r.change(ctx, id, func(c *Client) error {
		if c.Scope.Widens(scope) {
			if err := allowWider(); err != nil {
				return err
			}
		}
		c.Scope = scope
		return nil
	})
}

// Revoke cuts a client off for good. The new token version makes every live
// token fail on its next use (A3).
func (r *Registry) Revoke(ctx context.Context, id string) (Client, error) {
	for {
		c, err := r.change(ctx, id, func(c *Client) error {
			c.Status = StatusDisabled
			c.TokenVersion++
			return nil
		})
		// Revoking must not fail because someone edited the scope just now.
		if !errors.Is(err, ErrConflict) || ctx.Err() != nil {
			return c, err
		}
	}
}

func (r *Registry) change(ctx context.Context, id string, edit func(*Client) error) (Client, error) {
	c, err := r.Get(ctx, id)
	if err != nil {
		return Client{}, err
	}
	if err := edit(&c); err != nil {
		return Client{}, err
	}
	return c, r.table.Put(ctx, c)
}

// Seen updates last_seen_at, at most once a minute.
func (r *Registry) Seen(ctx context.Context, c Client) error {
	now := r.now()
	if now.Sub(c.LastSeenAt) < seenAtPrecision {
		return nil
	}
	return r.table.Set(ctx, c.ID, "last_seen_at", now)
}
