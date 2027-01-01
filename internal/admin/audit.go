package admin

import (
	"errors"
	"net/http"
	"strconv"
	"time"
	_ "time/tzdata" // the Lambda image has no time zone files

	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

const (
	defaultPage = 50
	maxPage     = 200
	maxQuery    = 200 // characters in a search text
)

// auditEntry, auditPage and auditSummary mirror AuditEntry, AuditPage and
// AuditSummary in web/src/api/types.ts.
type auditEntry struct {
	ID             string    `json:"id"`
	Time           time.Time `json:"ts"`
	ClientID       string    `json:"client_id"`
	ClientName     string    `json:"client_name"`
	SecretNames    []string  `json:"secret_names"`
	Method         string    `json:"method"`
	Host           string    `json:"host"`
	Path           string    `json:"path"`
	Decision       string    `json:"decision"`
	UpstreamStatus *int      `json:"upstream_status"`
	LatencyMS      int64     `json:"latency_ms"`
	SourceIP       string    `json:"source_ip"`
}

type auditPage struct {
	Items      []auditEntry `json:"items"`
	NextCursor *string      `json:"next_cursor"`
	Total      int          `json:"total"`
}

type dayCount struct {
	Day    string `json:"day"`
	Total  int    `json:"total"`
	Denied int    `json:"denied"`
}

type hourCount struct {
	Weekday int `json:"weekday"`
	Hour    int `json:"hour"`
	Total   int `json:"total"`
	Denied  int `json:"denied"`
}

type auditSummary struct {
	Total   int         `json:"total"`
	Allowed int         `json:"allowed"`
	Denied  int         `json:"denied"`
	Pending int         `json:"pending"`
	Days    []dayCount  `json:"days"`
	Hours   []hourCount `json:"hours"`
}

func (a *API) listAudit(w http.ResponseWriter, r *http.Request) error {
	f, loc, err := auditFilter(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	f.Decision, f.Text = q.Get("decision"), q.Get("q")
	switch f.Decision {
	case "", audit.Allowed, audit.Pending, "denied":
	default:
		return invalidQuery("decision must be allowed, denied or pending_approval.")
	}
	if len(f.Text) > maxQuery {
		return invalidQuery("q must have at most 200 characters.")
	}
	if day := q.Get("day"); day != "" {
		start, err := time.ParseInLocation(time.DateOnly, day, loc)
		if err != nil {
			return invalidQuery("day must be a date such as 2026-12-31.")
		}
		f.From, f.To = start, start.AddDate(0, 0, 1) // a day can have 23 or 25 hours
	}
	limit := defaultPage
	if s := q.Get("limit"); s != "" {
		if limit, err = strconv.Atoi(s); err != nil || limit < 1 {
			return invalidQuery("limit must be a number from 1 to 200.")
		}
		limit = min(limit, maxPage)
	}

	page, err := a.audit.List(r.Context(), f, q.Get("cursor"), limit)
	if errors.Is(err, audit.ErrBadCursor) {
		return invalidQuery("The cursor is not valid. Start again from the first page.")
	}
	if err != nil {
		return err
	}
	out := auditPage{Items: make([]auditEntry, len(page.Entries)), Total: page.Total}
	if page.Next != "" {
		out.NextCursor = &page.Next
	}
	for i, e := range page.Entries {
		out.Items[i] = toAuditEntry(e)
	}
	return httpjson.Write(w, http.StatusOK, out)
}

func (a *API) auditSummary(w http.ResponseWriter, r *http.Request) error {
	f, loc, err := auditFilter(r)
	if err != nil {
		return err
	}
	s, err := a.audit.Summarize(r.Context(), f, loc)
	if err != nil {
		return err
	}
	out := auditSummary{
		Total: s.Total, Allowed: s.Allowed, Denied: s.Denied, Pending: s.Pending,
		Days: make([]dayCount, len(s.Days)), Hours: make([]hourCount, len(s.Hours)),
	}
	for i, d := range s.Days {
		out.Days[i] = dayCount(d)
	}
	for i, h := range s.Hours {
		out.Hours[i] = hourCount(h)
	}
	return httpjson.Write(w, http.StatusOK, out)
}

// auditFilter reads the parameters that both endpoints share.
func auditFilter(r *http.Request) (audit.Filter, *time.Location, error) {
	q := r.URL.Query()
	loc, err := time.LoadLocation(q.Get("tz")) // an empty name is UTC
	if err != nil || loc == time.Local {
		return audit.Filter{}, nil, invalidQuery("tz must be a time zone name such as Asia/Kolkata.")
	}
	return audit.Filter{ClientID: q.Get("client_id"), Secret: q.Get("secret")}, loc, nil
}

func invalidQuery(detail string) error {
	return problem.New(http.StatusBadRequest, "invalid_query", detail)
}

func toAuditEntry(e audit.Entry) auditEntry {
	out := auditEntry{
		ID: e.ID, Time: e.Time, ClientID: e.ClientID, ClientName: e.ClientName, SecretNames: e.SecretNames,
		Method: e.Method, Host: e.Host, Path: e.Path, Decision: e.Decision, LatencyMS: e.LatencyMS, SourceIP: e.SourceIP,
	}
	if out.SecretNames == nil {
		out.SecretNames = []string{}
	}
	if e.UpstreamStatus != 0 {
		out.UpstreamStatus = &e.UpstreamStatus
	}
	return out
}
