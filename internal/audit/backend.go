package audit

import (
	"cmp"
	"context"
	"iter"
	"slices"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
)

// partition is all entries of one client, or of one UTC day.
type partition struct {
	client string
	day    string
}

type backend interface {
	put(ctx context.Context, r row) error
	// query yields the entries of p whose sort key is from "from" up to, but not
	// including, "to". The newest comes first.
	query(ctx context.Context, p partition, from, to string) iter.Seq2[Entry, error]
}

type dynamoBackend struct {
	db   *dynamodb.Client
	spec dynamo.Table
}

func (d *dynamoBackend) put(ctx context.Context, r row) error {
	it, err := attributevalue.MarshalMap(r)
	if err != nil {
		return err
	}
	_, err = d.db.PutItem(ctx, &dynamodb.PutItemInput{TableName: &d.spec.Name, Item: it})
	return err
}

func (d *dynamoBackend) query(ctx context.Context, p partition, from, to string) iter.Seq2[Entry, error] {
	in := &dynamodb.QueryInput{
		TableName:                &d.spec.Name,
		KeyConditionExpression:   aws.String("#pk = :pk AND #sk BETWEEN :from AND :to"),
		ExpressionAttributeNames: map[string]string{"#pk": d.spec.Key, "#sk": d.spec.Sort},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: p.client}, ":from": &types.AttributeValueMemberS{Value: from}, ":to": &types.AttributeValueMemberS{Value: to},
		},
		ScanIndexForward: aws.Bool(false),
	}
	if p.day != "" {
		in.IndexName = &d.spec.Index.Name
		in.ExpressionAttributeNames["#pk"] = d.spec.Index.Key
		in.ExpressionAttributeValues[":pk"] = &types.AttributeValueMemberS{Value: p.day}
	}
	return func(yield func(Entry, error) bool) {
		if from > to {
			return // DynamoDB refuses a range that is the wrong way round
		}
		pages := dynamodb.NewQueryPaginator(d.db, in)
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				yield(Entry{}, err)
				return
			}
			var entries []Entry
			if err := attributevalue.UnmarshalListOfMaps(page.Items, &entries); err != nil {
				yield(Entry{}, err)
				return
			}
			for _, e := range entries {
				if e.sortKey() == to { // BETWEEN includes both ends
					continue
				}
				if !yield(e, nil) {
					return
				}
			}
		}
	}
}

// memory is for tests and "make run". It keeps everything until Valet stops.
type memory struct {
	mu   sync.Mutex
	rows []row
}

func (m *memory) put(ctx context.Context, r row) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r.SecretNames = slices.Clone(r.SecretNames)
	for i, old := range m.rows {
		if old.ClientID == r.ClientID && old.SortKey == r.SortKey {
			m.rows[i] = r
			return nil
		}
	}
	m.rows = append(m.rows, r)
	return nil
}

func (m *memory) query(ctx context.Context, p partition, from, to string) iter.Seq2[Entry, error] {
	m.mu.Lock()
	defer m.mu.Unlock()
	var found []row
	for _, r := range m.rows {
		if (p.client == "" || r.ClientID == p.client) && (p.day == "" || r.Day == p.day) && r.SortKey >= from && r.SortKey < to {
			found = append(found, r)
		}
	}
	slices.SortFunc(found, func(a, b row) int { return cmp.Compare(b.SortKey, a.SortKey) })
	return func(yield func(Entry, error) bool) {
		if err := ctx.Err(); err != nil {
			yield(Entry{}, err)
			return
		}
		for _, r := range found {
			if !yield(r.Entry, nil) {
				return
			}
		}
	}
}
