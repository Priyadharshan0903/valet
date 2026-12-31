// Package dynamotest gives tests their own tables on DynamoDB Local.
package dynamotest

import (
	"context"
	"crypto/rand"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
)

// EndpointVar names the variable that turns the DynamoDB tests on.
const EndpointVar = "VALET_TEST_DYNAMODB_ENDPOINT"

// Client returns a DynamoDB Local client, or skips the test when EndpointVar
// is unset.
func Client(t testing.TB) *dynamodb.Client {
	t.Helper()
	endpoint := os.Getenv(EndpointVar)
	if endpoint == "" {
		t.Skipf("%s is not set", EndpointVar)
	}
	return dynamo.NewLocal(endpoint)
}

// Create makes a fresh copy of table under a unique name, so tests can run in
// parallel. The copy is deleted when the test ends.
func Create(t testing.TB, db *dynamodb.Client, table dynamo.Table) dynamo.Table {
	t.Helper()
	table.Name += "_" + rand.Text()
	if err := dynamo.EnsureTables(context.Background(), db, table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := db.DeleteTable(context.Background(), &dynamodb.DeleteTableInput{TableName: aws.String(table.Name)})
		if err != nil {
			t.Errorf("delete table: %v", err)
		}
	})
	return table
}

// Down returns a client for a DynamoDB that never answers.
func Down() *dynamodb.Client {
	return dynamodb.New(dynamodb.Options{
		Region: "local", BaseEndpoint: aws.String("http://127.0.0.1:1"), RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("TESTONLY", "TESTONLY", ""),
	})
}
