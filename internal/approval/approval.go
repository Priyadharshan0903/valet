// Package approval holds requests that wait for the owner. An approval covers one
// exact request, works once and lasts 15 minutes (H1).
package approval

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

// Table is valet_approvals.
var Table = dynamo.Table{Name: "valet_approvals", Key: "approval_id", TTL: true}

const (
	Lifetime = 15 * time.Minute

	// MaxOpen is how many requests of one client can wait at the same time, so that
	// an agent cannot flood the owner.
	MaxOpen = 5
)

type Status string

const (
	Pending  Status = "pending"
	Approved Status = "approved"
	Denied   Status = "denied"
	Used     Status = "used"
	Expired  Status = "expired" // never stored, worked out from the time
)

// Approval is one waiting request, as the owner sees it. It holds placeholders,
// never a secret value.
type Approval struct {
	table.Row
	ID          string    `dynamodbav:"approval_id"`
	ClientID    string    `dynamodbav:"client_id"`
	ClientName  string    `dynamodbav:"client_name"`
	RequestHash string    `dynamodbav:"request_hash"`
	SecretNames []string  `dynamodbav:"secret_names"`
	Method      string    `dynamodbav:"method"`
	Host        string    `dynamodbav:"host"`
	Path        string    `dynamodbav:"path"`
	Query       string    `dynamodbav:"query"`
	Headers     Preview   `dynamodbav:"headers"` // one "Name: value" per line, gone once the owner has decided
	Body        Preview   `dynamodbav:"body"`    // the same
	Status      Status    `dynamodbav:"status"`
	CreatedAt   time.Time `dynamodbav:"created_at"`
	DecidedAt   time.Time `dynamodbav:"decided_at"`
	ExpiresAt   int64     `dynamodbav:"expires_at"`
}

// Preview is the start of a text from the request, safe to show.
type Preview struct {
	Text string `dynamodbav:"text"`
	Size int    `dynamodbav:"size"` // of the whole text, in bytes
	Cut  bool   `dynamodbav:"cut"`  // Text does not show everything: it is too long, or a part is masked
}

// Open lists what one client is waiting for. It lives in the same table, so that
// the limit holds even when many requests arrive at once.
type Open struct {
	table.Row
	Key       string  `dynamodbav:"approval_id"` // "open#" and the client's ID
	Waiting   []entry `dynamodbav:"waiting"`
	ExpiresAt int64   `dynamodbav:"expires_at"`
}

type entry struct {
	ID        string `dynamodbav:"id"`
	ExpiresAt int64  `dynamodbav:"expires_at"`
}

type Store struct {
	approvals *table.Table[Approval]
	open      *table.Table[Open]
	now       func() time.Time
}

// New needs two views of Table.
func New(approvals *table.Table[Approval], open *table.Table[Open], now func() time.Time) *Store {
	return &Store{approvals: approvals, open: open, now: now}
}

// Request is what an approval is bound to. Every part of it that reaches the
// destination is here.
type Request struct {
	ClientID    string
	Method      string
	URL         string // whole, as the client wrote it
	Headers     map[string]string
	Body        []byte
	SecretNames []string
}

// Hash covers the whole request. Each part comes after its length, so two
// different requests can never give the same input.
func (r Request) Hash() string {
	h := sha256.New()
	number := func(n int) { _ = binary.Write(h, binary.BigEndian, uint64(n)) }
	text := func(s string) { number(len(s)); h.Write([]byte(s)) }

	text("valet approval v1")
	text(r.ClientID)
	text(r.Method)
	text(r.URL)
	number(len(r.Headers))
	for _, name := range slices.Sorted(maps.Keys(r.Headers)) {
		text(name)
		text(r.Headers[name])
	}
	text(string(r.Body))
	number(len(r.SecretNames))
	for _, name := range slices.Sorted(slices.Values(r.SecretNames)) {
		text(name)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Create saves a as waiting. The caller fills in what the owner needs to see.
func (s *Store) Create(ctx context.Context, a Approval) (Approval, error) {
	now := s.now()
	a.ID, a.Status, a.CreatedAt, a.ExpiresAt = "apr_"+rand.Text(), Pending, now, now.Add(Lifetime).Unix()
	err := s.changeOpen(ctx, a.ClientID, func(waiting []entry) ([]entry, error) {
		if len(waiting) >= MaxOpen {
			return nil, problem.New(http.StatusTooManyRequests, "too_many_approvals",
				"This client already has 5 requests that wait for the owner.")
		}
		return append(waiting, entry{ID: a.ID, ExpiresAt: a.ExpiresAt}), nil
	})
	if err != nil {
		return Approval{}, err
	}
	if err := s.approvals.Put(ctx, a); err != nil {
		// Nobody can decide it, so it must not take up a place. The client may have
		// gone away, so this does not stop with its request.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if s.approvals.Delete(ctx, a.ID) == nil {
			s.release(ctx, a)
		}
		return Approval{}, err
	}
	return a, nil
}

// release gives a's place to the next request. If this fails, the place is free
// again when the approval expires.
func (s *Store) release(ctx context.Context, a Approval) {
	_ = s.changeOpen(ctx, a.ClientID, func(waiting []entry) ([]entry, error) {
		return slices.DeleteFunc(waiting, func(e entry) bool { return e.ID == a.ID }), nil
	})
}

// changeOpen updates the client's list and drops what has expired.
func (s *Store) changeOpen(ctx context.Context, clientID string, change func([]entry) ([]entry, error)) error {
	for range 10 {
		o, err := s.open.Get(ctx, "open#"+clientID)
		if errors.Is(err, table.ErrNotFound) {
			o, err = Open{Key: "open#" + clientID}, nil
		}
		if err != nil {
			return err
		}
		now := s.now()
		o.Waiting = slices.DeleteFunc(o.Waiting, func(e entry) bool { return e.ExpiresAt <= now.Unix() })
		if o.Waiting, err = change(o.Waiting); err != nil {
			return err
		}
		o.ExpiresAt = now.Add(Lifetime).Unix()
		if err := s.open.Put(ctx, o); !errors.Is(err, table.ErrConflict) {
			return err
		}
	}
	return problem.New(http.StatusTooManyRequests, "too_many_approvals", "Too many requests asked for approval at the same moment.")
}

func (s *Store) status(a Approval) Status {
	if (a.Status == Pending || a.Status == Approved) && s.now().Unix() >= a.ExpiresAt {
		return Expired
	}
	return a.Status
}

var notFound = problem.New(http.StatusNotFound, "approval_not_found", "There is no such approval, or it is long over.")

func (s *Store) get(ctx context.Context, id string) (Approval, error) {
	a, err := s.approvals.Get(ctx, id)
	if errors.Is(err, table.ErrNotFound) || err == nil && a.Status == "" { // a client's list has no status
		return Approval{}, notFound
	}
	a.Status = s.status(a)
	return a, err
}

// Get returns an approval of this client. To another client it does not exist.
func (s *Store) Get(ctx context.Context, clientID, id string) (Approval, error) {
	a, err := s.get(ctx, id)
	if err == nil && a.ClientID != clientID {
		return Approval{}, notFound
	}
	return a, err
}

// Use spends an approval on the request with this hash. Of two callers at the same
// moment, one gets an error. It must run before the request is forwarded: if the
// destination then fails, the approval is still spent.
func (s *Store) Use(ctx context.Context, clientID, id, hash string) error {
	a, err := s.Get(ctx, clientID, id)
	if err != nil {
		return err
	}
	refuse := func(code, detail string) error { return problem.New(http.StatusForbidden, code, detail) }
	used := refuse("approval_used", "This approval was already used. Each one covers a single request.")
	switch a.Status {
	case Approved:
	case Pending:
		return refuse("approval_pending", "The owner has not decided yet.")
	case Denied:
		return refuse("approval_denied", "The owner denied this request.")
	case Expired:
		return refuse("approval_expired", "This approval is older than 15 minutes.")
	default:
		return used
	}
	if a.RequestHash != hash {
		return refuse("approval_mismatch", "The request is not the one that the owner approved.")
	}
	a.Status = Used
	if err := s.approvals.Put(ctx, a); errors.Is(err, table.ErrConflict) {
		return used
	} else if err != nil {
		return err
	}
	return nil
}

// List returns every approval, the newest first.
func (s *Store) List(ctx context.Context) ([]Approval, error) {
	all, err := s.approvals.Scan(ctx)
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(a Approval) bool { return a.Status == "" })
	for i := range all {
		if all[i].Status = s.status(all[i]); all[i].Status != Pending {
			all[i].Headers, all[i].Body = Preview{}, Preview{} // DynamoDB can be late in deleting it
		}
	}
	slices.SortFunc(all, func(a, b Approval) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return all, nil
}

// Decide records the owner's answer. An approval can be decided once.
func (s *Store) Decide(ctx context.Context, id string, approve bool) (Approval, error) {
	a, err := s.get(ctx, id)
	if err != nil {
		return Approval{}, err
	}
	over := problem.New(http.StatusConflict, "approval_over", "This request is no longer waiting.")
	if a.Status != Pending {
		return Approval{}, over
	}
	a.Status, a.DecidedAt, a.Headers, a.Body = Denied, s.now(), Preview{}, Preview{}
	if approve {
		a.Status = Approved
	}
	if err := s.approvals.Put(ctx, a); errors.Is(err, table.ErrConflict) {
		return Approval{}, over
	} else if err != nil {
		return Approval{}, err
	}
	s.release(ctx, a)
	return a, nil
}
