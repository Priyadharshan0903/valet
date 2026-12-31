// Package ratelimit keeps one client from flooding Valet (A5).
package ratelimit

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

// Table is valet_ratelimit (PLAN.md section 4). Its key is client_id#minute.
var Table = dynamo.Table{Name: "valet_ratelimit", Key: "client_minute", TTL: true}

// Window counts the requests of one client in one minute.
type Window struct {
	table.Row
	Key       string `dynamodbav:"client_minute"`
	Count     int    `dynamodbav:"count"`
	ExpiresAt int64  `dynamodbav:"expires_at"`
}

// Limiter counts in fixed windows of a minute. All instances of Valet share the
// counter, so the limit holds however many of them run.
type Limiter struct {
	windows *table.Table[Window]
	now     func() time.Time
}

func New(windows *table.Table[Window], now func() time.Time) *Limiter {
	return &Limiter{windows: windows, now: now}
}

// Allow counts one request. Over the limit it returns a 429. If the counter does
// not answer, it returns an error too, and the caller must refuse the request.
func (l *Limiter) Allow(ctx context.Context, clientID string, perMinute int) error {
	now := l.now()
	minute := now.Truncate(time.Minute)
	key := clientID + "#" + strconv.FormatInt(minute.Unix(), 10)
	n, err := l.windows.Count(ctx, key, "count", minute.Add(2*time.Minute))
	if err != nil {
		return err
	}
	if n <= perMinute {
		return nil
	}
	p := problem.New(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("This client may send %d requests per minute.", perMinute))
	wait := minute.Add(time.Minute).Sub(now)
	p.Header = http.Header{"Retry-After": {strconv.Itoa(int(wait.Seconds()) + 1)}}
	return p
}
