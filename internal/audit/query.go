package audit

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"sync"
	"time"
)

// Filter picks entries. An empty field matches everything.
type Filter struct {
	ClientID string
	Secret   string
	Decision string    // Allowed, Pending, or "denied" for every denial
	Text     string    // part of the host, path, a secret name or the decision
	From     time.Time // inclusive
	To       time.Time // exclusive
}

func (f Filter) matches(e Entry) bool {
	switch {
	case f.Secret != "" && !slices.Contains(e.SecretNames, f.Secret):
		return false
	case f.Decision == "denied":
		if !e.denied() {
			return false
		}
	case f.Decision != "" && e.Decision != f.Decision:
		return false
	}
	text := e.Host + e.Path + " " + strings.Join(e.SecretNames, " ") + " " + e.Decision
	return strings.Contains(strings.ToLower(text), strings.ToLower(strings.TrimSpace(f.Text)))
}

func (e Entry) denied() bool { return strings.HasPrefix(e.Decision, denied) }

// span turns the filter into a range of sort keys and the partitions that hold
// it, newest first. Entries older than Retention are left out, because DynamoDB
// can be days late in deleting them.
func (l *Log) span(f Filter) (parts []partition, from, to string) {
	start, end := l.now().Add(-Retention), l.now().Add(time.Minute) // other instances may be a little ahead
	if f.From.After(start) {
		start = f.From
	}
	if !f.To.IsZero() && f.To.Before(end) {
		end = f.To
	}
	from, to = timeKey(start), timeKey(end)
	if f.ClientID != "" {
		return []partition{{client: f.ClientID}}, from, to
	}
	first := start.UTC().Truncate(24 * time.Hour)
	for d := end.UTC().Truncate(24 * time.Hour); !d.Before(first); d = d.AddDate(0, 0, -1) {
		parts = append(parts, partition{day: d.Format(dayOnly)})
	}
	return parts, from, to
}

// Page is one page of entries, newest first.
type Page struct {
	Entries []Entry
	Next    string // the cursor of the next page, empty on the last one
	Total   int    // matches on all pages, counted when the first page was read
}

// ErrBadCursor means that a cursor did not come from List.
var ErrBadCursor = errors.New("audit: the cursor is not valid")

// cursor points at the last entry of a page. It carries the total, so that only
// the first page has to count.
type cursor struct {
	After string `json:"a"`
	Total int    `json:"t"`
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func parseCursor(s string) (cursor, error) {
	var c cursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &c) != nil {
		return c, ErrBadCursor
	}
	stamp, id, _ := strings.Cut(c.After, "#")
	if _, err := time.Parse(keyTime, stamp); err != nil || id == "" {
		return c, ErrBadCursor
	}
	return c, nil
}

// List returns up to limit entries that match f. Pass the Next of a page as
// after to get the one that follows.
func (l *Log) List(ctx context.Context, f Filter, after string, limit int) (Page, error) {
	parts, from, to := l.span(f)
	var c cursor
	if after != "" {
		var err error
		if c, err = parseCursor(after); err != nil {
			return Page{}, err
		}
		to = min(to, c.After)
		if f.ClientID == "" {
			// Skip the days that earlier pages have covered.
			parts = slices.DeleteFunc(parts, func(p partition) bool { return p.day > c.After[:len(dayOnly)] })
		}
	}
	page := Page{Total: c.Total}
	for e, err := range l.walk(ctx, parts, from, to) {
		if err != nil {
			return Page{}, fmt.Errorf("audit: %w", err)
		}
		if !f.matches(e) {
			continue
		}
		if len(page.Entries) < limit {
			page.Entries = append(page.Entries, e)
			continue
		}
		// There is more, so the total needs a count.
		if after == "" {
			page.Total = 0
			if err := l.each(ctx, f, func(Entry) { page.Total++ }); err != nil {
				return Page{}, err
			}
		}
		page.Next = cursor{After: page.Entries[limit-1].sortKey(), Total: page.Total}.String()
		return page, nil
	}
	if after == "" {
		page.Total = len(page.Entries)
	}
	return page, nil
}

func (l *Log) walk(ctx context.Context, parts []partition, from, to string) iter.Seq2[Entry, error] {
	return func(yield func(Entry, error) bool) {
		for _, p := range parts {
			for e, err := range l.b.query(ctx, p, from, to) {
				if !yield(e, err) || err != nil {
					return
				}
			}
		}
	}
}

// each calls fn for every match, in no particular order and one at a time. It
// reads several days at once.
func (l *Log) each(ctx context.Context, f Filter, fn func(Entry)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	parts, from, to := l.span(f)
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 10)
	for _, p := range parts {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			for e, err := range l.b.query(ctx, p, from, to) {
				if err != nil {
					cancel(fmt.Errorf("audit: %w", err)) // only the first cause counts
					return
				}
				if f.matches(e) {
					mu.Lock()
					fn(e)
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return context.Cause(ctx)
}

// Summary holds the counts behind the dashboard's charts.
type Summary struct {
	Total, Allowed, Denied, Pending int
	Days                            []DayCount
	Hours                           []HourCount
}

type DayCount struct {
	Day           string // YYYY-MM-DD in the owner's time zone
	Total, Denied int
}

type HourCount struct {
	Weekday, Hour int // Monday is 0
	Total, Denied int
}

// Summarize counts the entries that match f, by day and by hour of the week in
// loc. Days and hours without a request are left out.
func (l *Log) Summarize(ctx context.Context, f Filter, loc *time.Location) (Summary, error) {
	var s Summary
	days, hours := map[string]*DayCount{}, map[[2]int]*HourCount{}
	err := l.each(ctx, f, func(e Entry) {
		t := e.Time.In(loc)
		day, ok := days[t.Format(dayOnly)]
		if !ok {
			day = &DayCount{Day: t.Format(dayOnly)}
			days[day.Day] = day
		}
		slot := [2]int{(int(t.Weekday()) + 6) % 7, t.Hour()}
		hour, ok := hours[slot]
		if !ok {
			hour = &HourCount{Weekday: slot[0], Hour: slot[1]}
			hours[slot] = hour
		}
		s.Total++
		day.Total++
		hour.Total++
		switch {
		case e.denied():
			s.Denied++
			day.Denied++
			hour.Denied++
		case e.Decision == Allowed:
			s.Allowed++
		default:
			s.Pending++
		}
	})
	if err != nil {
		return Summary{}, err
	}
	for _, d := range days {
		s.Days = append(s.Days, *d)
	}
	for _, h := range hours {
		s.Hours = append(s.Hours, *h)
	}
	slices.SortFunc(s.Days, func(a, b DayCount) int { return cmp.Compare(a.Day, b.Day) })
	slices.SortFunc(s.Hours, func(a, b HourCount) int {
		return cmp.Or(cmp.Compare(a.Weekday, b.Weekday), cmp.Compare(a.Hour, b.Hour))
	})
	return s, nil
}
