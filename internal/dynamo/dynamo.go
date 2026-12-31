// Package dynamo builds DynamoDB clients and, in dev only, creates tables.
// Each store package declares its own Table next to the code that uses it.
package dynamo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// Table describes a table's key. In AWS, Terraform creates the same table.
type Table struct {
	Name string
	Key  string // partition key, always a string
	TTL  bool   // records expire through TTLAttribute
}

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
		_, err := db.CreateTable(ctx, &dynamodb.CreateTableInput{
			TableName:            aws.String(t.Name),
			BillingMode:          types.BillingModePayPerRequest,
			AttributeDefinitions: []types.AttributeDefinition{{AttributeName: aws.String(t.Key), AttributeType: types.ScalarAttributeTypeS}},
			KeySchema:            []types.KeySchemaElement{{AttributeName: aws.String(t.Key), KeyType: types.KeyTypeHash}},
		})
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
