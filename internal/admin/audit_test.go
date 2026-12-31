package admin

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/audit"
)

func (x *harness) entry(t *testing.T, id string, at time.Time, decision string, status int) {
	t.Helper()
	err := x.log.Write(context.Background(), audit.Entry{
		ID: id, Time: at, ClientID: "cli_a", ClientName: "laptop", SecretNames: []string{"GITHUB_TOKEN"},
		Method: "GET", Host: "api.github.com", Path: "/user", Decision: decision, UpstreamStatus: status, LatencyMS: 12, SourceIP: "192.0.2.1",
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestListAudit(t *testing.T) {
	x := newHarness(t)
	// 20:00 UTC yesterday is already today in Kolkata.
	evening := time.Now().UTC().Truncate(24 * time.Hour).Add(-4 * time.Hour)
	x.entry(t, "r1", evening.Add(-2*time.Hour), audit.Allowed, 200)
	x.entry(t, "r2", evening, audit.Denied("route_not_allowed"), 0)
	x.entry(t, "r3", evening.Add(time.Minute), audit.Pending, 0)

	list := func(query string) (ids string, next *string, total int) {
		t.Helper()
		rec := x.do("GET", "/audit?"+query, "")
		var p auditPage
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", query, rec.Code, rec.Body)
		}
		for _, i := range p.Items {
			ids += i.ID + " "
		}
		return strings.TrimSpace(ids), p.NextCursor, p.Total
	}
	utcDay := evening.Format(time.DateOnly)
	localDay := evening.AddDate(0, 0, 1).Format(time.DateOnly)
	for query, want := range map[string]string{
		"":                                "r3 r2 r1",
		"client_id=cli_a":                 "r3 r2 r1",
		"client_id=cli_b":                 "",
		"secret=OTHER":                    "",
		"decision=denied":                 "r2",
		"decision=allowed":                "r1",
		"q=route":                         "r2",
		"day=" + utcDay:                   "r3 r2 r1",
		"day=" + localDay:                 "",
		"limit=100000":                    "r3 r2 r1",
		"tz=Asia/Kolkata&day=" + utcDay:   "r1",
		"tz=Asia/Kolkata&day=" + localDay: "r3 r2",
	} {
		if ids, next, _ := list(query); ids != want || next != nil {
			t.Errorf("%q: got %q with next cursor %v, want %q", query, ids, next, want)
		}
	}
	ids, next, total := list("limit=2")
	if ids != "r3 r2" || next == nil || total != 3 {
		t.Fatalf("page 1: %q, cursor %v, total %d", ids, next, total)
	}
	if ids, next, total = list("limit=2&cursor=" + url.QueryEscape(*next)); ids != "r1" || next != nil || total != 3 {
		t.Errorf("page 2: %q, cursor %v, total %d", ids, next, total)
	}

	for _, bad := range []string{"decision=x", "day=today", "limit=0", "limit=x", "cursor=x", "tz=Nowhere/Land", "tz=Local", "tz=../etc/passwd", "q=" + strings.Repeat("a", 201)} {
		if rec := x.do("GET", "/audit?"+bad, ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_query") {
			t.Errorf("%s: %d %s, want 400", bad, rec.Code, rec.Body)
		}
	}
}

// The JSON must have the shape of the types in web/src/api/types.ts.
func TestAuditJSON(t *testing.T) {
	x := newHarness(t)
	if got := x.do("GET", "/audit", "").Body.String(); got != `{"items":[],"next_cursor":null,"total":0}` {
		t.Errorf("an empty page is %s", got)
	}
	if got := x.do("GET", "/audit/summary", "").Body.String(); got != `{"total":0,"allowed":0,"denied":0,"pending":0,"days":[],"hours":[]}` {
		t.Errorf("an empty summary is %s", got)
	}
	at := time.Now().UTC().AddDate(0, 0, -1).Truncate(24 * time.Hour).Add(23*time.Hour + 30*time.Minute)
	x.entry(t, "r1", at, audit.Denied("rate_limited"), 0)
	x.entry(t, "r2", at.Add(-time.Hour), audit.Allowed, 200)
	got := x.do("GET", "/audit?limit=1&decision=denied", "").Body.String()
	want := `{"items":[{"id":"r1","ts":"` + at.Format(time.RFC3339) + `","client_id":"cli_a","client_name":"laptop","secret_names":["GITHUB_TOKEN"],` +
		`"method":"GET","host":"api.github.com","path":"/user","decision":"denied:rate_limited","upstream_status":null,"latency_ms":12,"source_ip":"192.0.2.1"}],"next_cursor":null,"total":1}`
	if got != want {
		t.Errorf("page:\ngot  %s\nwant %s", got, want)
	}

	var s auditSummary
	if err := json.Unmarshal(x.do("GET", "/audit/summary?tz=Asia/Kolkata&client_id=cli_a", "").Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	// 22:30 and 23:30 UTC are 04:00 and 05:00 on the next day.
	if s.Total != 2 || s.Allowed != 1 || s.Denied != 1 || len(s.Days) != 1 || s.Days[0].Day != at.AddDate(0, 0, 1).Format(time.DateOnly) ||
		len(s.Hours) != 2 || s.Hours[0].Hour != 4 || s.Hours[1] != (hourCount{s.Hours[0].Weekday, 5, 1, 1}) {
		t.Errorf("summary = %+v", s)
	}
}
