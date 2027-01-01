package table

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
)

type dynamoBackend struct {
	db   *dynamodb.Client
	spec dynamo.Table
}

func (d *dynamoBackend) key(key string) item {
	return item{d.spec.Key: &types.AttributeValueMemberS{Value: key}}
}

func (d *dynamoBackend) wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("table: %s %s: %w", what, d.spec.Name, err)
}

func (d *dynamoBackend) get(ctx context.Context, key string) (item, error) {
	out, err := d.db.GetItem(ctx, &dynamodb.GetItemInput{TableName: &d.spec.Name, Key: d.key(key), ConsistentRead: aws.Bool(true)})
	if err != nil {
		return nil, d.wrap("get from", err)
	}
	if out.Item == nil {
		return nil, ErrNotFound
	}
	return out.Item, nil
}

func (d *dynamoBackend) put(ctx context.Context, it item, oldRevision int) error {
	in := &dynamodb.PutItemInput{
		TableName:                &d.spec.Name,
		Item:                     it,
		ConditionExpression:      aws.String("attribute_not_exists(#key)"),
		ExpressionAttributeNames: map[string]string{"#key": d.spec.Key},
	}
	if oldRevision > 0 {
		in.ConditionExpression = aws.String("#revision = :revision")
		in.ExpressionAttributeNames = map[string]string{"#revision": "revision"}
		in.ExpressionAttributeValues = item{":revision": number(oldRevision)}
	}
	_, err := d.db.PutItem(ctx, in)
	if conditionFailed(err) {
		return ErrConflict
	}
	return d.wrap("put into", err)
}

func (d *dynamoBackend) scan(ctx context.Context) ([]item, error) {
	var out []item
	pages := dynamodb.NewScanPaginator(d.db, &dynamodb.ScanInput{TableName: &d.spec.Name, ConsistentRead: aws.Bool(true)})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, d.wrap("scan", err)
		}
		out = append(out, page.Items...)
	}
	return out, nil
}

func (d *dynamoBackend) delete(ctx context.Context, key string) error {
	_, err := d.db.DeleteItem(ctx, &dynamodb.DeleteItemInput{TableName: &d.spec.Name, Key: d.key(key)})
	return d.wrap("delete from", err)
}

func (d *dynamoBackend) set(ctx context.Context, key, attr string, value types.AttributeValue) error {
	_, err := d.db.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.spec.Name,
		Key:                       d.key(key),
		UpdateExpression:          aws.String("SET #attr = :value"),
		ConditionExpression:       aws.String("attribute_exists(#key)"),
		ExpressionAttributeNames:  map[string]string{"#attr": attr, "#key": d.spec.Key},
		ExpressionAttributeValues: item{":value": value},
	})
	if conditionFailed(err) {
		return ErrNotFound
	}
	return d.wrap("update", err)
}

func (d *dynamoBackend) add(ctx context.Context, key, attr string, expiresAt int64) (int, error) {
	out, err := d.db.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &d.spec.Name,
		Key:                       d.key(key),
		UpdateExpression:          aws.String("ADD #attr :one SET #ttl = :ttl"),
		ExpressionAttributeNames:  map[string]string{"#attr": attr, "#ttl": dynamo.TTLAttribute},
		ExpressionAttributeValues: item{":one": number(1), ":ttl": number(int(expiresAt))},
		ReturnValues:              types.ReturnValueUpdatedNew,
	})
	if err != nil {
		return 0, d.wrap("count in", err)
	}
	n, ok := out.Attributes[attr].(*types.AttributeValueMemberN)
	if !ok {
		return 0, fmt.Errorf("table: %s returned no %s", d.spec.Name, attr)
	}
	return strconv.Atoi(n.Value)
}

func conditionFailed(err error) bool {
	_, failed := errors.AsType[*types.ConditionalCheckFailedException](err)
	return failed
}
