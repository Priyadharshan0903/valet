package vault

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
)

// SecretsTable is valet_secrets (PLAN.md section 4).
var SecretsTable = dynamo.Table{Name: "valet_secrets", Key: "name"}

// DynamoStore is a SecretStore on DynamoDB. Reads are strongly consistent, so
// a deleted or rotated secret is never served from a stale replica.
type DynamoStore struct {
	db    *dynamodb.Client
	table string
}

var _ SecretStore = (*DynamoStore)(nil)

func NewDynamoStore(db *dynamodb.Client, table dynamo.Table) *DynamoStore {
	return &DynamoStore{db: db, table: table.Name}
}

// sealedItem and secretItem are the stored form. SecretRecord stays free of
// DynamoDB tags, so the attribute names live in one place.
type sealedItem struct {
	Ciphertext       []byte `dynamodbav:"ciphertext"`
	Nonce            []byte `dynamodbav:"nonce"`
	EncryptedDataKey []byte `dynamodbav:"encrypted_data_key"`
	Version          int    `dynamodbav:"version"`
}

type policyItem struct {
	AllowedHosts   []string `dynamodbav:"allowed_hosts"`
	AllowedRoutes  []string `dynamodbav:"allowed_routes"`
	AllowedIn      []string `dynamodbav:"allowed_in"`
	ApprovalRoutes []string `dynamodbav:"approval_routes"`
}

type secretItem struct {
	Name     string `dynamodbav:"name"`
	Revision int    `dynamodbav:"revision"`
	sealedItem
	Previous    *sealedItem `dynamodbav:"previous_version,omitempty"`
	Fingerprint string      `dynamodbav:"fingerprint"`
	Policy      policyItem  `dynamodbav:"policy"`
	CreatedAt   time.Time   `dynamodbav:"created_at"`
	RotatedAt   time.Time   `dynamodbav:"rotated_at"`
	LastUsedAt  time.Time   `dynamodbav:"last_used_at"`
}

// listProjection leaves out every sealed attribute, so List cannot fetch
// ciphertext. Most of these names are DynamoDB reserved words, hence the "#".
const listProjection = "#name, #revision, #version, #fingerprint, #policy, #created_at, #rotated_at, #last_used_at"

func (s *DynamoStore) Put(ctx context.Context, rec SecretRecord) error {
	if rec.Name == "" {
		return errors.New("vault: secret name is empty")
	}
	it := toItem(rec)
	it.Revision = rec.nextRevision()
	item, err := attributevalue.MarshalMap(it)
	if err != nil {
		return fmt.Errorf("vault: encode secret %s: %w", rec.Name, err)
	}
	put := &dynamodb.PutItemInput{
		TableName:                &s.table,
		Item:                     item,
		ConditionExpression:      aws.String("attribute_not_exists(#name)"),
		ExpressionAttributeNames: map[string]string{"#name": "name"},
	}
	if rec.Revision > 0 {
		put.ConditionExpression = aws.String("#revision = :revision")
		put.ExpressionAttributeNames = map[string]string{"#revision": "revision"}
		put.ExpressionAttributeValues = map[string]types.AttributeValue{
			":revision": &types.AttributeValueMemberN{Value: strconv.Itoa(rec.Revision)},
		}
	}
	_, err = s.db.PutItem(ctx, put)
	if _, changed := errors.AsType[*types.ConditionalCheckFailedException](err); changed {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("vault: put secret %s: %w", rec.Name, err)
	}
	return nil
}

func (s *DynamoStore) Get(ctx context.Context, name string) (SecretRecord, error) {
	if name == "" { // DynamoDB refuses an empty key
		return SecretRecord{}, cmp.Or(ctx.Err(), ErrNotFound)
	}
	out, err := s.db.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.table,
		Key:            secretKey(name),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return SecretRecord{}, fmt.Errorf("vault: get secret %s: %w", name, err)
	}
	if out.Item == nil {
		return SecretRecord{}, ErrNotFound
	}
	var it secretItem
	if err := attributevalue.UnmarshalMap(out.Item, &it); err != nil {
		return SecretRecord{}, fmt.Errorf("vault: decode secret %s: %w", name, err)
	}
	return it.record(), nil
}

func (s *DynamoStore) List(ctx context.Context) ([]SecretMeta, error) {
	out := []SecretMeta{}
	pages := dynamodb.NewScanPaginator(s.db, &dynamodb.ScanInput{
		TableName:            &s.table,
		ConsistentRead:       aws.Bool(true),
		ProjectionExpression: aws.String(listProjection),
		ExpressionAttributeNames: map[string]string{
			"#name": "name", "#revision": "revision", "#version": "version", "#fingerprint": "fingerprint", "#policy": "policy",
			"#created_at": "created_at", "#rotated_at": "rotated_at", "#last_used_at": "last_used_at",
		},
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("vault: list secrets: %w", err)
		}
		var items []secretItem
		if err := attributevalue.UnmarshalListOfMaps(page.Items, &items); err != nil {
			return nil, fmt.Errorf("vault: decode secrets: %w", err)
		}
		for _, it := range items {
			out = append(out, it.record().Meta())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *DynamoStore) Delete(ctx context.Context, name string) error {
	if name == "" {
		return cmp.Or(ctx.Err(), ErrNotFound)
	}
	_, err := s.db.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:                &s.table,
		Key:                      secretKey(name),
		ConditionExpression:      aws.String("attribute_exists(#name)"),
		ExpressionAttributeNames: map[string]string{"#name": "name"},
	})
	if _, missing := errors.AsType[*types.ConditionalCheckFailedException](err); missing {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("vault: delete secret %s: %w", name, err)
	}
	return nil
}

func (s *DynamoStore) Touch(ctx context.Context, name string, usedAt time.Time) error {
	at, err := attributevalue.Marshal(usedAt)
	if err != nil {
		return fmt.Errorf("vault: encode time: %w", err)
	}
	_, err = s.db.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &s.table,
		Key:                       secretKey(name),
		UpdateExpression:          aws.String("SET last_used_at = :at"),
		ConditionExpression:       aws.String("attribute_exists(#name)"),
		ExpressionAttributeNames:  map[string]string{"#name": "name"},
		ExpressionAttributeValues: map[string]types.AttributeValue{":at": at},
	})
	if _, missing := errors.AsType[*types.ConditionalCheckFailedException](err); missing {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("vault: touch secret %s: %w", name, err)
	}
	return nil
}

func (s *DynamoStore) DropPrevious(ctx context.Context, name string, rotatedAt time.Time) error {
	at, err := attributevalue.Marshal(rotatedAt)
	if err != nil {
		return fmt.Errorf("vault: encode time: %w", err)
	}
	_, err = s.db.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &s.table,
		Key:                       secretKey(name),
		UpdateExpression:          aws.String("REMOVE previous_version"),
		ConditionExpression:       aws.String("rotated_at = :at"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":at": at},
	})
	if _, changed := errors.AsType[*types.ConditionalCheckFailedException](err); changed {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vault: drop the previous version of %s: %w", name, err)
	}
	return nil
}

func secretKey(name string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{"name": &types.AttributeValueMemberS{Value: name}}
}

func toItem(r SecretRecord) secretItem {
	it := secretItem{
		Name:        r.Name,
		Revision:    r.Revision,
		sealedItem:  sealedItem(r.Current),
		Fingerprint: r.Fingerprint,
		Policy:      policyItem(r.Policy),
		CreatedAt:   r.CreatedAt,
		RotatedAt:   r.RotatedAt,
		LastUsedAt:  r.LastUsedAt,
	}
	if r.Previous != nil {
		prev := sealedItem(*r.Previous)
		it.Previous = &prev
	}
	return it
}

func (it secretItem) record() SecretRecord {
	r := SecretRecord{
		Name:        it.Name,
		Revision:    it.Revision,
		Current:     Sealed(it.sealedItem),
		Fingerprint: it.Fingerprint,
		Policy:      Policy(it.Policy),
		CreatedAt:   it.CreatedAt,
		RotatedAt:   it.RotatedAt,
		LastUsedAt:  it.LastUsedAt,
	}
	if it.Previous != nil {
		prev := Sealed(*it.Previous)
		r.Previous = &prev
	}
	return r
}
