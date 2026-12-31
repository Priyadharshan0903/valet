package table

import (
	"context"
	"maps"
	"strconv"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
)

type memory struct {
	spec  dynamo.Table
	mu    sync.Mutex
	items map[string]item
}

func newMemory(spec dynamo.Table) *memory { return &memory{spec: spec, items: map[string]item{}} }

func (m *memory) get(ctx context.Context, key string) (item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[key]
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	return it, nil // items are replaced, never changed in place
}

func (m *memory) put(ctx context.Context, it item, oldRevision int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := it[m.spec.Key].(*types.AttributeValueMemberS).Value
	m.mu.Lock()
	defer m.mu.Unlock()
	stored := 0
	if old, ok := m.items[key]; ok {
		stored, _ = revisionOf(old)
	}
	if stored != oldRevision {
		return ErrConflict
	}
	m.items[key] = it
	m.dropExpired()
	return nil
}

// dropExpired stands in for DynamoDB's TTL, an hour late, so that code cannot
// rely on it being on time.
func (m *memory) dropExpired() {
	if !m.spec.TTL {
		return
	}
	limit := time.Now().Add(-time.Hour).Unix()
	maps.DeleteFunc(m.items, func(_ string, it item) bool {
		n, ok := it[dynamo.TTLAttribute].(*types.AttributeValueMemberN)
		if !ok {
			return false
		}
		at, err := strconv.ParseInt(n.Value, 10, 64)
		return err == nil && at > 0 && at < limit // 0 means it never expires
	})
}

func (m *memory) scan(ctx context.Context) ([]item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]item, 0, len(m.items))
	for _, it := range m.items {
		out = append(out, it)
	}
	return out, ctx.Err()
}

func (m *memory) delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, key)
	return nil
}

func (m *memory) set(ctx context.Context, key, attr string, value types.AttributeValue) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[key]
	if !ok {
		return ErrNotFound
	}
	it = maps.Clone(it)
	it[attr] = value
	m.items[key] = it
	return nil
}
