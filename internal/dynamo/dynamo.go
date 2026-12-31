// Package dynamo builds DynamoDB clients and, in dev only, creates tables.
// Each store package declares its own Table next to the code that uses it.
package dynamo

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// Table describes the keys of a table. In AWS, Terraform creates the same table.
// Every key is a string.
type Table struct {
	Name  string
	Key   string // partition key
	Sort  string // sort key, empty if there is none
	Index *Index // a second way to look records up, nil if there is none
	TTL   bool   // records expire through TTLAttribute
}

// Index is a global secondary index that holds whole records.
type Index struct{ Name, Key, Sort string }

// TTLAttribute holds the time a record expires, in epoch seconds.
const TTLAttribute = "expires_at"

// New returns a client for real DynamoDB, using the ambient AWS identity.
func New(ctx context.Context) (*dynamodb.Client, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("dynamo: load AWS config: %w", err)
	}
	return dynamodb.NewFromConfig(cfg), nil
}

// NewLocal returns a client for DynamoDB Local. Its credentials are fixed and
// fake, so a mistake in dev can never reach a real AWS account. It retries for
// a few seconds, because the container accepts connections before it is ready.
func NewLocal(endpoint string) *dynamodb.Client {
	return dynamodb.New(dynamodb.Options{
		BaseEndpoint: aws.String(endpoint),
		Region:       "ap-south-1",
		Credentials:  credentials.NewStaticCredentialsProvider("local", "local", ""),
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 15
			o.MaxBackoff = time.Second
		}),
	})
}

// EnsureTables creates the tables that are missing. Dev and tests only: in
// prod, Terraform owns the tables.
func EnsureTables(ctx context.Context, db *dynamodb.Client, tables ...Table) error {
	for _, t := range tables {
		_, err := db.CreateTable(ctx, createInput(t))
		if _, exists := errors.AsType[*types.ResourceInUseException](err); exists {
			continue
		}
		if err != nil {
			return fmt.Errorf("dynamo: create table %s: %w", t.Name, err)
		}
		wait := dynamodb.NewTableExistsWaiter(db)
		if err := wait.Wait(ctx, &dynamodb.DescribeTableInput{TableName: aws.String(t.Name)}, 30*time.Second); err != nil {
			return fmt.Errorf("dynamo: wait for table %s: %w", t.Name, err)
		}
		if t.TTL {
			_, err := db.UpdateTimeToLive(ctx, &dynamodb.UpdateTimeToLiveInput{
				TableName:               aws.String(t.Name),
				TimeToLiveSpecification: &types.TimeToLiveSpecification{AttributeName: aws.String(TTLAttribute), Enabled: aws.Bool(true)},
			})
			if err != nil {
				return fmt.Errorf("dynamo: turn on TTL for %s: %w", t.Name, err)
			}
		}
	}
	return nil
}

func createInput(t Table) *dynamodb.CreateTableInput {
	in := &dynamodb.CreateTableInput{
		TableName:   aws.String(t.Name),
		BillingMode: types.BillingModePayPerRequest,
		KeySchema:   keySchema(t.Key, t.Sort),
	}
	keys := []string{t.Key, t.Sort}
	if t.Index != nil {
		in.GlobalSecondaryIndexes = []types.GlobalSecondaryIndex{{
			IndexName:  aws.String(t.Index.Name),
			KeySchema:  keySchema(t.Index.Key, t.Index.Sort),
			Projection: &types.Projection{ProjectionType: types.ProjectionTypeAll},
		}}
		keys = append(keys, t.Index.Key, t.Index.Sort)
	}
	slices.Sort(keys)
	for _, k := range slices.Compact(keys) {
		if k != "" {
			in.AttributeDefinitions = append(in.AttributeDefinitions,
				types.AttributeDefinition{AttributeName: aws.String(k), AttributeType: types.ScalarAttributeTypeS})
		}
	}
	return in
}

func keySchema(key, sort string) []types.KeySchemaElement {
	out := []types.KeySchemaElement{{AttributeName: aws.String(key), KeyType: types.KeyTypeHash}}
	if sort != "" {
		out = append(out, types.KeySchemaElement{AttributeName: aws.String(sort), KeyType: types.KeyTypeRange})
	}
	return out
}
