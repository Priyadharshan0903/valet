// Package table keeps small records in DynamoDB, or in memory for tests and
// "make run". Both back ends store the same encoded items and follow the same
// rules, so code that works in memory works on DynamoDB.
package table

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
)

var (
	ErrNotFound = errors.New("table: record not found")
	// ErrConflict means the record changed, appeared or went away since it was
	// read.
	ErrConflict = errors.New("table: record was changed by someone else")
)

// Row belongs in every record. Its revision goes up by one on every Put.
type Row struct {
	Revision int `dynamodbav:"revision"`
}

type item = map[string]types.AttributeValue

type backend interface {
	get(ctx context.Context, key string) (item, error)
	put(ctx context.Context, it item, oldRevision int) error
	scan(ctx context.Context) ([]item, error)
	delete(ctx context.Context, key string) error
	set(ctx context.Context, key, attr string, value types.AttributeValue) error
	add(ctx context.Context, key, attr string, expiresAt int64) (int, error)
}

// Table stores records of type T. T is a struct with dynamodbav tags that embeds
// Row and has the table's key as a string field. If the table has a TTL, T also
// has an expires_at field in epoch seconds. DynamoDB can be days late in deleting
// an expired record, so callers must check the time themselves.
type Table[T any] struct {
	spec dynamo.Table
	b    backend
}

// New returns a table on DynamoDB, or in memory if db is nil.
func New[T any](db *dynamodb.Client, spec dynamo.Table) *Table[T] {
	if db == nil {
		return &Table[T]{spec: spec, b: newMemory(spec)}
	}
	return &Table[T]{spec: spec, b: &dynamoBackend{db: db, spec: spec}}
}

// Get returns ErrNotFound if there is no record. The read is strongly
// consistent.
func (t *Table[T]) Get(ctx context.Context, key string) (T, error) {
	var v T
	it, err := t.b.get(ctx, key)
	if err != nil {
		return v, err
	}
	if err := attributevalue.UnmarshalMap(it, &v); err != nil {
		return v, fmt.Errorf("table: decode %s: %w", t.spec.Name, err)
	}
	return v, nil
}

// Put saves v only if the stored record still has v's revision, and returns
// ErrConflict otherwise. Revision 0 means that the record must not exist yet, so
// of two callers that create the same key at the same moment, one fails.
func (t *Table[T]) Put(ctx context.Context, v T) error {
	it, err := attributevalue.MarshalMap(v)
	if err != nil {
		return fmt.Errorf("table: encode %s: %w", t.spec.Name, err)
	}
	rev, err := revisionOf(it)
	if err != nil {
		return err
	}
	it["revision"] = number(rev + 1)
	return t.b.put(ctx, it, rev)
}

// Scan returns every record, in no particular order.
func (t *Table[T]) Scan(ctx context.Context) ([]T, error) {
	items, err := t.b.scan(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(items))
	if err := attributevalue.UnmarshalListOfMaps(items, &out); err != nil {
		return nil, fmt.Errorf("table: decode %s: %w", t.spec.Name, err)
	}
	return out, nil
}

// Delete removes a record. A missing one is not an error.
func (t *Table[T]) Delete(ctx context.Context, key string) error { return t.b.delete(ctx, key) }

// Set changes one attribute of an existing record and leaves the revision
// alone, so it never makes someone else's Put fail.
func (t *Table[T]) Set(ctx context.Context, key, attr string, value any) error {
	av, err := attributevalue.Marshal(value)
	if err != nil {
		return fmt.Errorf("table: encode %s: %w", attr, err)
	}
	return t.b.set(ctx, key, attr, av)
}

// Count adds one to a number and returns the new value. It creates the record if
// there is none. Callers at the same moment each get a different value.
func (t *Table[T]) Count(ctx context.Context, key, attr string, expiresAt time.Time) (int, error) {
	return t.b.add(ctx, key, attr, expiresAt.Unix())
}

func number(n int) types.AttributeValue {
	return &types.AttributeValueMemberN{Value: strconv.Itoa(n)}
}

func revisionOf(it item) (int, error) {
	n, ok := it["revision"].(*types.AttributeValueMemberN)
	if !ok {
		return 0, errors.New("table: the record type does not embed table.Row")
	}
	return strconv.Atoi(n.Value)
}
