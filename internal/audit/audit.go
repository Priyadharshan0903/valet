// Package audit records what every client asked for and what Valet decided (L1).
// An entry never holds a secret value, a query string or a body.
package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
)

// Retention is how long entries are kept.
const Retention = 90 * 24 * time.Hour

// Table is valet_audit. Its key finds the entries of one client. The index finds
// the entries of all clients for one UTC day.
var Table = dynamo.Table{
	Name: "valet_audit", Key: "client_id", Sort: "ts_id",
	Index: &dynamo.Index{Name: "by_day", Key: "day", Sort: "ts_id"},
	TTL:   true,
}

// The values of Entry.Decision. A denial is "denied:" and the error code.
const (
	Allowed = "allowed"
	Pending = "pending_approval"
	denied  = "denied:"
)

// Denied is the decision for a request that was refused with this error code.
func Denied(code string) string { return denied + code }

// Entry is one request to /v1/proxy.
type Entry struct {
	ID             string    `dynamodbav:"request_id"`
	Time           time.Time `dynamodbav:"ts"`
	ClientID       string    `dynamodbav:"client_id"`
	ClientName     string    `dynamodbav:"client_name"` // as it was at the time
	SecretNames    []string  `dynamodbav:"secret_names"`
	Method         string    `dynamodbav:"method"`
	Host           string    `dynamodbav:"host"`
	Path           string    `dynamodbav:"path"` // without the query string
	Decision       string    `dynamodbav:"decision"`
	UpstreamStatus int       `dynamodbav:"upstream_status"` // 0 if the destination did not answer
	LatencyMS      int64     `dynamodbav:"latency_ms"`
	SourceIP       string    `dynamodbav:"source_ip"`
}

// row is an Entry as it is stored.
type row struct {
	Entry
	SortKey   string `dynamodbav:"ts_id"` // ts#request_id
	Day       string `dynamodbav:"day"`   // in UTC
	ExpiresAt int64  `dynamodbav:"expires_at"`
}

// keyTime has a fixed width, so that text order is time order.
const (
	keyTime = "2006-01-02T15:04:05.000Z"
	dayOnly = "2006-01-02"
)

func timeKey(t time.Time) string { return t.UTC().Format(keyTime) }

func (e Entry) sortKey() string { return timeKey(e.Time) + "#" + e.ID }

// Log is the audit log.
type Log struct {
	b   backend
	now func() time.Time
}

// New returns a log on DynamoDB, or in memory if db is nil.
func New(db *dynamodb.Client, spec dynamo.Table, now func() time.Time) *Log {
	if db == nil {
		return &Log{b: &memory{}, now: now}
	}
	return &Log{b: &dynamoBackend{db: db, spec: spec}, now: now}
}

// Write stores e. Writing an entry with the same client, time and ID again
// replaces it, so one request can never leave two.
func (l *Log) Write(ctx context.Context, e Entry) error {
	if e.ClientID == "" || e.ID == "" || e.Time.IsZero() || e.Decision == "" {
		return errors.New("audit: the entry is not complete")
	}
	e.Time = e.Time.UTC().Truncate(time.Millisecond)
	r := row{Entry: e, SortKey: e.sortKey(), Day: e.Time.Format(dayOnly), ExpiresAt: e.Time.Add(Retention).Unix()}
	if err := l.b.put(ctx, r); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}
