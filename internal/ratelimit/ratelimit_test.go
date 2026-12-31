package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/table"
)

func TestBurst(t *testing.T) {
	now := time.Now().Truncate(time.Minute).Add(50 * time.Second)
	burst := func(t *testing.T, windows *table.Table[Window]) {
		// Two limiters, like two Lambda instances that share the table.
		a, b := New(windows, func() time.Time { return now }), New(windows, func() time.Time { return now })
		var allowed, limited atomic.Int32
		var wg sync.WaitGroup
		for i := range 30 {
			l := a
			if i%2 == 0 {
				l = b
			}
			wg.Go(func() {
				err := l.Allow(context.Background(), "cli_a", 10)
				if p, ok := errors.AsType[*problem.Problem](err); ok && p.Status == http.StatusTooManyRequests && p.Header.Get("Retry-After") == "11" {
					limited.Add(1)
				} else if err == nil {
					allowed.Add(1)
				} else {
					t.Errorf("err = %v", err)
				}
			})
		}
		wg.Wait()
		if allowed.Load() != 10 || limited.Load() != 20 {
			t.Errorf("%d allowed and %d limited, want 10 and 20", allowed.Load(), limited.Load())
		}
		if err := a.Allow(context.Background(), "cli_b", 10); err != nil {
			t.Errorf("another client is limited too: %v", err)
		}
		later := New(windows, func() time.Time { return now.Add(10 * time.Second) })
		if err := later.Allow(context.Background(), "cli_a", 10); err != nil {
			t.Errorf("the next minute is limited too: %v", err)
		}
	}
	t.Run("memory", func(t *testing.T) { burst(t, table.New[Window](nil, Table)) })
	t.Run("DynamoDB", func(t *testing.T) {
		db := dynamotest.Client(t)
		burst(t, table.New[Window](db, dynamotest.Create(t, db, Table)))
	})
}

func TestNoLimitMeansNoRequests(t *testing.T) {
	if New(table.New[Window](nil, Table), time.Now).Allow(context.Background(), "cli_a", 0) == nil {
		t.Error("a client with a limit of 0 got through")
	}
}

func TestBrokenCounterRefuses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if New(table.New[Window](nil, Table), time.Now).Allow(ctx, "cli_a", 10) == nil {
		t.Error("the request was allowed without being counted")
	}
}
