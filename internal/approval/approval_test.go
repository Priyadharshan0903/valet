package approval

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

var ctx = context.Background()

func code(err error) string {
	if p, ok := errors.AsType[*problem.Problem](err); ok {
		return p.Code
	}
	return ""
}

// both runs a test in memory and on DynamoDB Local. Setting *now moves the clock.
func both(t *testing.T, test func(t *testing.T, s *Store, now *time.Time)) {
	run := func(t *testing.T, approvals *table.Table[Approval], open *table.Table[Open]) {
		now := time.Now()
		test(t, New(approvals, open, func() time.Time { return now }), &now)
	}
	t.Run("memory", func(t *testing.T) { run(t, table.New[Approval](nil, Table), table.New[Open](nil, Table)) })
	t.Run("DynamoDB", func(t *testing.T) {
		db := dynamotest.Client(t)
		spec := dynamotest.Create(t, db, Table)
		run(t, table.New[Approval](db, spec), table.New[Open](db, spec))
	})
}

func create(t *testing.T, s *Store, client string) Approval {
	t.Helper()
	a, err := s.Create(ctx, Approval{
		ClientID: client, ClientName: "laptop", RequestHash: "hash", Method: "DELETE", Host: "example.com", Path: "/x",
		SecretNames: []string{"A"}, Body: Preview{Text: "TESTONLY-body", Size: 13},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestApproveThenUseOnce(t *testing.T) {
	both(t, func(t *testing.T, s *Store, _ *time.Time) {
		a := create(t, s, "cli_a")
		if err := s.Use(ctx, "cli_a", a.ID, "hash"); code(err) != "approval_pending" {
			t.Errorf("before the owner decided: %v", err)
		}
		got, err := s.Decide(ctx, a.ID, true)
		if err != nil || got.Status != Approved || got.Body != (Preview{}) {
			t.Fatalf("Decide = %+v, %v", got, err)
		}
		if _, err := s.Decide(ctx, a.ID, false); code(err) != "approval_over" {
			t.Errorf("a second decision: %v", err)
		}
		if err := s.Use(ctx, "cli_a", a.ID, "other"); code(err) != "approval_mismatch" {
			t.Errorf("another request: %v", err)
		}
		if err := s.Use(ctx, "cli_b", a.ID, "hash"); code(err) != "approval_not_found" {
			t.Errorf("another client: %v", err)
		}
		if _, err := s.Get(ctx, "cli_b", a.ID); code(err) != "approval_not_found" {
			t.Errorf("another client can see it: %v", err)
		}

		// Of many callers at the same moment, one gets through.
		var won atomic.Int32
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if err := s.Use(ctx, "cli_a", a.ID, "hash"); err == nil {
					won.Add(1)
				} else if code(err) != "approval_used" {
					t.Errorf("err = %v", err)
				}
			})
		}
		wg.Wait()
		if won.Load() != 1 {
			t.Errorf("the approval worked %d times", won.Load())
		}
	})
}

func TestDenyAndExpire(t *testing.T) {
	both(t, func(t *testing.T, s *Store, now *time.Time) {
		denied, waiting, approved := create(t, s, "cli_a"), create(t, s, "cli_a"), create(t, s, "cli_a")
		if _, err := s.Decide(ctx, denied.ID, false); err != nil {
			t.Fatal(err)
		}
		if err := s.Use(ctx, "cli_a", denied.ID, "hash"); code(err) != "approval_denied" {
			t.Errorf("denied: %v", err)
		}
		if _, err := s.Decide(ctx, approved.ID, true); err != nil {
			t.Fatal(err)
		}

		// The records are still there, because DynamoDB can be late in deleting them.
		*now = now.Add(Lifetime)
		if err := s.Use(ctx, "cli_a", approved.ID, "hash"); code(err) != "approval_expired" {
			t.Errorf("approved, but too old: %v", err)
		}
		if _, err := s.Decide(ctx, waiting.ID, true); code(err) != "approval_over" {
			t.Errorf("approving too late: %v", err)
		}
		all, err := s.List(ctx)
		if err != nil || len(all) != 3 {
			t.Fatalf("List = %+v, %v", all, err)
		}
		for _, a := range all {
			if a.Status == Pending || a.Body != (Preview{}) {
				t.Errorf("listed after it expired: %+v", a)
			}
		}
	})
}

func TestLimitOfWaitingRequests(t *testing.T) {
	both(t, func(t *testing.T, s *Store, now *time.Time) {
		var made, refused atomic.Int32
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if _, err := s.Create(ctx, Approval{ClientID: "cli_a"}); err == nil {
					made.Add(1)
				} else if code(err) == "too_many_approvals" {
					refused.Add(1)
				} else {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if made.Load() > MaxOpen || made.Load() == 0 || made.Load()+refused.Load() != 20 {
			t.Fatalf("%d waiting and %d refused, want at most %d waiting", made.Load(), refused.Load(), MaxOpen)
		}
		for range MaxOpen - int(made.Load()) {
			create(t, s, "cli_a")
		}
		if _, err := s.Create(ctx, Approval{ClientID: "cli_a"}); code(err) != "too_many_approvals" {
			t.Fatalf("one too many: %v", err)
		}
		b := create(t, s, "cli_b") // the limit is per client

		all, err := s.List(ctx)
		if err != nil || len(all) != MaxOpen+1 {
			t.Fatalf("%d approvals, %v", len(all), err)
		}
		for _, a := range all {
			if a.ID != b.ID {
				if _, err := s.Decide(ctx, a.ID, false); err != nil { // a decision makes room
					t.Fatal(err)
				}
				break
			}
		}
		create(t, s, "cli_a")
		*now = now.Add(Lifetime) // and so does time
		for range MaxOpen {
			create(t, s, "cli_a")
		}
	})
}

// H1: every part of the request counts, and no part can slip into the next one.
func TestFailedCreateFreesItsPlace(t *testing.T) {
	db := dynamotest.Client(t)
	spec := dynamotest.Create(t, db, Table)
	s := New(table.New[Approval](db, spec), table.New[Open](db, spec), time.Now)
	for range MaxOpen {
		tooBig := Approval{ClientID: "cli_a", Body: Preview{Text: strings.Repeat("x", 500<<10)}} // for DynamoDB
		if _, err := s.Create(ctx, tooBig); err == nil || code(err) != "" {
			t.Fatalf("err = %v, want one from DynamoDB", err)
		}
	}
	create(t, s, "cli_a")
}

func TestHash(t *testing.T) {
	base := func() Request {
		return Request{ClientID: "c", Method: "POST", URL: "https://example.com/a?b=1", Headers: map[string]string{"A": "1", "B": "2"}, Body: []byte("body"), SecretNames: []string{"X", "Y"}}
	}
	seen := map[string]string{base().Hash(): "the original"}
	for name, change := range map[string]func(*Request){
		"client":            func(r *Request) { r.ClientID = "d" },
		"method":            func(r *Request) { r.Method = "PUT" },
		"query":             func(r *Request) { r.URL += "2" },
		"header value":      func(r *Request) { r.Headers["A"] = "2" },
		"header name":       func(r *Request) { delete(r.Headers, "A"); r.Headers["C"] = "1" },
		"another header":    func(r *Request) { r.Headers["C"] = "" },
		"a header less":     func(r *Request) { delete(r.Headers, "B") },
		"swapped values":    func(r *Request) { r.Headers["A"], r.Headers["B"] = "2", "1" },
		"moved header text": func(r *Request) { r.Headers = map[string]string{"A": "1B", "2": ""} },
		"body":              func(r *Request) { r.Body = []byte("bodY") },
		"text moved out":    func(r *Request) { r.URL += "b"; r.Body = []byte("ody") },
		"secrets":           func(r *Request) { r.SecretNames = []string{"XY"} },
	} {
		r := base()
		change(&r)
		if other, dup := seen[r.Hash()]; dup {
			t.Errorf("%s has the same hash as %s", name, other)
		}
		seen[r.Hash()] = name
	}
	again := base()
	again.SecretNames = []string{"Y", "X"}
	if again.Hash() != base().Hash() {
		t.Error("the order of the secret names changes the hash")
	}
}

func TestPreview(t *testing.T) {
	mask := func(s string) string { return strings.ReplaceAll(s, "TESTONLY-key", "[hidden]") }
	for name, tt := range map[string]struct {
		body []byte
		want Preview
	}{
		"empty":            {nil, Preview{}},
		"text":             {[]byte("{\n\t\"a\": \"é\"}"), Preview{Text: "{\n\t\"a\": \"é\"}", Size: 13}},
		"a key":            {[]byte("x TESTONLY-key"), Preview{Text: "x [hidden]", Size: 14, Cut: true}},
		"reversed reading": {[]byte("a\u202eb\x00\r"), Preview{Text: `a\u{202E}b\u{0}\u{D}`, Size: 7}},
		"not text":         {[]byte{0xff, 0xfe}, Preview{Text: "(not text)", Size: 2, Cut: true}},
		"long":             {bytes.Repeat([]byte("é"), 3000), Preview{Text: strings.Repeat("é", 1024), Size: 6000, Cut: true}},
	} {
		if got := NewPreview(tt.body, mask); got != tt.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	got := NewHeaderPreview(map[string]string{"Stripe-Account": "acct_1", "Authorization": "Bearer {{secret:A}}", "X": "TESTONLY-key"}, mask)
	if got.Text != "Authorization: Bearer {{secret:A}}\nStripe-Account: acct_1\nX: [hidden]\n" {
		t.Errorf("headers: %q", got.Text)
	}
	if !got.Cut {
		t.Error("the owner is not told that a header is masked")
	}

	// A key at the cut must not show its first half.
	if got := NewPreview([]byte(strings.Repeat("a", maxPreview-4)+"TESTONLY-key"), mask); strings.Contains(got.Text, "TEST") {
		t.Error("the preview shows a part of a key")
	}
}
