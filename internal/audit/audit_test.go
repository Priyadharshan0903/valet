package audit

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
)

var now = time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour) // noon, so "2 hours ago" is the same day

// onBoth runs a test in memory and on DynamoDB Local.
func onBoth(t *testing.T, test func(t *testing.T, l *Log)) {
	clock := func() time.Time { return now }
	t.Run("memory", func(t *testing.T) { test(t, New(nil, Table, clock)) })
	t.Run("DynamoDB", func(t *testing.T) {
		db := dynamotest.Client(t)
		test(t, New(db, dynamotest.Create(t, db, Table), clock))
	})
}

func write(t *testing.T, l *Log, e Entry) {
	t.Helper()
	if e.ClientID == "" {
		e.ClientID = "cli_a"
	}
	if e.Decision == "" {
		e.Decision = Allowed
	}
	if err := l.Write(context.Background(), e); err != nil {
		t.Fatal(err)
	}
}

// ids reads every page and returns the IDs in order.
func ids(t *testing.T, l *Log, f Filter, limit int) []string {
	t.Helper()
	var out []string
	after, total := "", -1
	for {
		p, err := l.List(context.Background(), f, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Entries {
			out = append(out, e.ID)
		}
		if total == -1 {
			total = p.Total
		}
		if p.Total != total {
			t.Errorf("the total changed from %d to %d between pages", total, p.Total)
		}
		if p.Next == "" {
			break
		}
		if len(p.Entries) != limit {
			t.Fatalf("a page before the last one has %d entries, want %d", len(p.Entries), limit)
		}
		after = p.Next
	}
	if total != len(out) {
		t.Errorf("total = %d, but there are %d entries", total, len(out))
	}
	return out
}

func TestWriteAndRead(t *testing.T) {
	onBoth(t, func(t *testing.T, l *Log) {
		e := Entry{
			ID: "r1", Time: now.Add(-time.Second), ClientID: "cli_a", ClientName: "laptop", SecretNames: []string{"A", "B"},
			Method: "GET", Host: "example.com", Path: "/user", Decision: Allowed, SourceIP: "203.0.113.7",
		}
		write(t, l, e)
		e.UpstreamStatus, e.LatencyMS = 200, 42 // the second write adds the result
		write(t, l, e)
		p, err := l.List(context.Background(), Filter{}, "", 10)
		if err != nil || len(p.Entries) != 1 || !reflect.DeepEqual(p.Entries[0], e) {
			t.Fatalf("got %+v, %v\nwant only %+v", p.Entries, err, e)
		}
	})
}

// Entries on several days, by two clients, some of them in the same
// millisecond. No page size may skip or repeat one.
func TestPagesHaveNoGapsOrDuplicates(t *testing.T) {
	onBoth(t, func(t *testing.T, l *Log) {
		var want []string
		for i := range 25 {
			id := fmt.Sprintf("r%02d", 99-i) // newest first, ties in reverse ID order
			write(t, l, Entry{ID: id, Time: now.Add(-time.Duration(i/3) * 7 * time.Hour), ClientID: []string{"cli_a", "cli_b"}[i%2]})
			want = append(want, id)
		}
		for _, limit := range []int{1, 2, 3, 7, 24, 25, 200} {
			if got := ids(t, l, Filter{}, limit); !slices.Equal(got, want) {
				t.Errorf("limit %d: got  %v\nwant %v", limit, got, want)
			}
		}
		if got := ids(t, l, Filter{ClientID: "cli_b"}, 5); len(got) != 12 || !slices.IsSortedFunc(got, func(a, b string) int { return -compare(a, b) }) {
			t.Errorf("one client: %v", got)
		}

		// A new entry must not shift the pages that follow.
		p, err := l.List(context.Background(), Filter{}, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		write(t, l, Entry{ID: "new", Time: now.Add(time.Second)})
		if p, err = l.List(context.Background(), Filter{}, p.Next, 1); err != nil || p.Entries[0].ID != want[10] {
			t.Errorf("page 2 starts with %+v, %v; want %s", p.Entries, err, want[10])
		}
	})
}

func compare(a, b string) int {
	if a < b {
		return -1
	}
	return 1
}

func TestFilters(t *testing.T) {
	onBoth(t, func(t *testing.T, l *Log) {
		write(t, l, Entry{ID: "old", Time: now.Add(-Retention - time.Hour)})
		write(t, l, Entry{ID: "week", Time: now.AddDate(0, 0, -7), Host: "api.github.com", Path: "/user", SecretNames: []string{"GITHUB_TOKEN"}})
		write(t, l, Entry{ID: "denied", Time: now.Add(-3 * time.Hour), ClientID: "cli_b", Host: "api.stripe.com", Path: "/v1/charges", SecretNames: []string{"STRIPE_KEY"}, Decision: Denied("route_not_allowed")})
		write(t, l, Entry{ID: "pending", Time: now.Add(-2 * time.Hour), Host: "api.github.com", Path: "/repos/x", SecretNames: []string{"GITHUB_TOKEN"}, Decision: Pending})
		for name, tt := range map[string]struct {
			f    Filter
			want []string
		}{
			"all, without expired ones": {Filter{}, []string{"pending", "denied", "week"}},
			"client":                    {Filter{ClientID: "cli_b"}, []string{"denied"}},
			"unknown client":            {Filter{ClientID: "cli_x"}, nil},
			"secret":                    {Filter{Secret: "GITHUB_TOKEN"}, []string{"pending", "week"}},
			"part of a secret name":     {Filter{Secret: "GITHUB"}, nil},
			"allowed":                   {Filter{Decision: Allowed}, []string{"week"}},
			"denied":                    {Filter{Decision: "denied"}, []string{"denied"}},
			"pending":                   {Filter{Decision: Pending}, []string{"pending"}},
			"text in host and path":     {Filter{Text: "GitHub.com/re"}, []string{"pending"}},
			"text in the decision":      {Filter{Text: "route_not"}, []string{"denied"}},
			"text in a secret name":     {Filter{Text: "stripe_"}, []string{"denied"}},
			"client and text":           {Filter{ClientID: "cli_a", Text: "stripe"}, nil},
			"from is included":          {Filter{From: now.Add(-3 * time.Hour)}, []string{"pending", "denied"}},
			"to is not":                 {Filter{To: now.Add(-3 * time.Hour)}, []string{"week"}},
			"before the retention time": {Filter{To: now.Add(-Retention - time.Minute)}, nil},
			"the same for one client":   {Filter{ClientID: "cli_a", To: now.Add(-Retention - time.Minute)}, nil},
			"an empty range":            {Filter{From: now, To: now.Add(-time.Hour)}, nil},
			"a day in the future":       {Filter{From: now.AddDate(0, 0, 2)}, nil},
		} {
			for _, limit := range []int{1, 50} {
				if got := ids(t, l, tt.f, limit); !slices.Equal(got, tt.want) {
					t.Errorf("%s, limit %d: got %v, want %v", name, limit, got, tt.want)
				}
			}
		}
	})
}

func TestSummaryUsesTheOwnersTimeZone(t *testing.T) {
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Fatal(err)
	}
	// Sunday 20:00 UTC is Monday 01:30 in Kolkata.
	sunday := now.AddDate(0, 0, -7-int(now.Weekday())).Add(8 * time.Hour)
	onBoth(t, func(t *testing.T, l *Log) {
		write(t, l, Entry{ID: "1", Time: sunday})
		write(t, l, Entry{ID: "2", Time: sunday.Add(5 * time.Minute), Decision: Denied("rate_limited")})
		write(t, l, Entry{ID: "3", Time: sunday.Add(-3 * time.Hour), Decision: Pending})
		write(t, l, Entry{ID: "4", Time: sunday, ClientID: "cli_b"})

		got, err := l.Summarize(context.Background(), Filter{ClientID: "cli_a"}, kolkata)
		if err != nil {
			t.Fatal(err)
		}
		sun, mon := sunday.Format(dayOnly), sunday.AddDate(0, 0, 1).Format(dayOnly)
		want := Summary{
			Total: 3, Allowed: 1, Denied: 1, Pending: 1,
			Days:  []DayCount{{sun, 1, 0}, {mon, 2, 1}},
			Hours: []HourCount{{0, 1, 2, 1}, {6, 22, 1, 0}},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
		if all, err := l.Summarize(context.Background(), Filter{}, time.UTC); err != nil || all.Total != 4 || len(all.Days) != 1 {
			t.Errorf("all clients in UTC: %+v, %v", all, err)
		}
	})
}

func TestBadCursor(t *testing.T) {
	l := New(nil, Table, time.Now)
	for _, c := range []string{"%", "bm90IGpzb24", cursor{}.String(), cursor{After: "yesterday#1"}.String()} {
		if _, err := l.List(context.Background(), Filter{}, c, 10); !errors.Is(err, ErrBadCursor) {
			t.Errorf("%q: err = %v, want ErrBadCursor", c, err)
		}
	}
}

// A store that fails must not look like an empty log.
func TestErrorsAreReturned(t *testing.T) {
	onBoth(t, func(t *testing.T, l *Log) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := l.Write(ctx, Entry{ID: "1", Time: now, ClientID: "a", Decision: Allowed}); err == nil {
			t.Error("Write returned no error")
		}
		if _, err := l.List(ctx, Filter{}, "", 10); err == nil {
			t.Error("List returned no error")
		}
		if _, err := l.Summarize(ctx, Filter{}, time.UTC); err == nil {
			t.Error("Summarize returned no error")
		}
	})
	if New(nil, Table, time.Now).Write(context.Background(), Entry{ID: "1", Time: now, Decision: Allowed}) == nil {
		t.Error("an entry without a client was stored")
	}
}
