package table

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
)

type record struct {
	Row
	ID        string    `dynamodbav:"id"`
	Names     []string  `dynamodbav:"names"`
	Data      []byte    `dynamodbav:"data"`
	At        time.Time `dynamodbav:"at"`
	ExpiresAt int64     `dynamodbav:"expires_at"`
}

// onBoth runs a test in memory and on DynamoDB Local.
func onBoth(t *testing.T, test func(t *testing.T, tbl *Table[record])) {
	spec := dynamo.Table{Name: "valet_test", Key: "id", TTL: true}
	t.Run("memory", func(t *testing.T) { test(t, New[record](nil, spec)) })
	t.Run("DynamoDB", func(t *testing.T) {
		db := dynamotest.Client(t)
		test(t, New[record](db, dynamotest.Create(t, db, spec)))
	})
}

func TestTable(t *testing.T) {
	onBoth(t, func(t *testing.T, tbl *Table[record]) {
		ctx := context.Background()
		if _, err := tbl.Get(ctx, "a"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get missing: %v", err)
		}
		if err := tbl.Set(ctx, "a", "names", []string{"x"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Set missing: %v", err)
		}
		if err := tbl.Delete(ctx, "a"); err != nil {
			t.Fatalf("Delete missing: %v", err)
		}

		want := record{ID: "a", Names: []string{"n"}, Data: []byte{1, 2}, At: time.Date(2026, 12, 31, 1, 2, 3, 4, time.UTC), ExpiresAt: time.Now().Add(time.Hour).Unix()}
		if err := tbl.Put(ctx, want); err != nil {
			t.Fatal(err)
		}
		want.Revision = 1
		got, err := tbl.Get(ctx, "a")
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("Get = %+v, %v; want %+v", got, err, want)
		}

		// Changing what Get returned must not change the table.
		got.Data[0], got.Names[0] = 9, "changed"
		if again, _ := tbl.Get(ctx, "a"); !reflect.DeepEqual(again, want) {
			t.Fatal("the table shares memory with its callers")
		}

		// Set keeps the revision, so a Put based on the older read still works.
		if err := tbl.Set(ctx, "a", "names", []string{"set"}); err != nil {
			t.Fatal(err)
		}
		if got, _ = tbl.Get(ctx, "a"); got.Revision != 1 || got.Names[0] != "set" {
			t.Fatalf("after Set: %+v", got)
		}

		stale := got
		if err := tbl.Put(ctx, got); err != nil {
			t.Fatal(err)
		}
		if err := tbl.Put(ctx, stale); !errors.Is(err, ErrConflict) {
			t.Errorf("a stale Put: %v, want ErrConflict", err)
		}
		if err := tbl.Put(ctx, record{ID: "a"}); !errors.Is(err, ErrConflict) {
			t.Errorf("creating an existing record: %v, want ErrConflict", err)
		}

		if err := tbl.Put(ctx, record{ID: "b"}); err != nil {
			t.Fatal(err)
		}
		if all, err := tbl.Scan(ctx); err != nil || len(all) != 2 {
			t.Fatalf("Scan = %d records, %v; want 2", len(all), err)
		}
		if err := tbl.Delete(ctx, "a"); err != nil {
			t.Fatal(err)
		}
		if err := tbl.Put(ctx, stale); !errors.Is(err, ErrConflict) {
			t.Errorf("a Put after a delete: %v, want ErrConflict", err)
		}
	})
}

// Replay protection rests on this: of many creators, exactly one wins.
func TestOnlyOneCreatorWins(t *testing.T) {
	onBoth(t, func(t *testing.T, tbl *Table[record]) {
		var won atomic.Int32
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				err := tbl.Put(context.Background(), record{ID: "same"})
				if err == nil {
					won.Add(1)
				} else if !errors.Is(err, ErrConflict) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n := won.Load(); n != 1 {
			t.Fatalf("%d creators won, want 1", n)
		}
	})
}

func TestMemoryDropsOldRecords(t *testing.T) {
	ctx := context.Background()
	tbl := New[record](nil, dynamo.Table{Name: "t", Key: "id", TTL: true})
	for id, at := range map[string]time.Time{"old": time.Now().Add(-2 * time.Hour), "just expired": time.Now().Add(-time.Minute)} {
		if err := tbl.Put(ctx, record{ID: id, ExpiresAt: at.Unix()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tbl.Put(ctx, record{ID: "new", ExpiresAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if _, err := tbl.Get(ctx, "old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an old record is still there: %v", err)
	}
	if _, err := tbl.Get(ctx, "just expired"); err != nil {
		t.Errorf("a record vanished on time, which DynamoDB does not promise: %v", err)
	}
}

func TestRecordMustEmbedRow(t *testing.T) {
	type bare struct {
		ID string `dynamodbav:"id"`
	}
	if err := New[bare](nil, dynamo.Table{Name: "t", Key: "id"}).Put(context.Background(), bare{ID: "a"}); err == nil {
		t.Fatal("a record without a revision was accepted")
	}
}

func TestCountGivesEveryCallerItsOwnNumber(t *testing.T) {
	onBoth(t, func(t *testing.T, tbl *Table[record]) {
		const callers = 20
		var seen [callers + 1]atomic.Int32
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				n, err := tbl.Count(context.Background(), "a", "count", time.Now().Add(time.Hour))
				if err != nil || n < 1 || n > callers {
					t.Errorf("Count = %d, %v", n, err)
					return
				}
				seen[n].Add(1)
			})
		}
		wg.Wait()
		for n := 1; n <= callers; n++ {
			if got := seen[n].Load(); got != 1 {
				t.Errorf("%d callers got the number %d", got, n)
			}
		}
		if n, err := tbl.Count(context.Background(), "b", "count", time.Now()); n != 1 || err != nil {
			t.Errorf("another key starts at %d, %v", n, err)
		}
	})
}
