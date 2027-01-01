package auth

import (
	"context"
	"errors"
	"time"

	"github.com/Priyadharshan0903/valet/internal/dynamo"
	"github.com/Priyadharshan0903/valet/internal/table"
)

// ReplayTable is valet_dpop_replay and DenylistTable is valet_jti_denylist
// (PLAN.md section 4).
var (
	ReplayTable   = dynamo.Table{Name: "valet_dpop_replay", Key: "jti", TTL: true}
	DenylistTable = dynamo.Table{Name: "valet_jti_denylist", Key: "jti", TTL: true}
)

// replayTTL is longer than any proof or assertion is valid, so an ID is never
// forgotten while it could still be used.
const replayTTL = 5 * time.Minute

// JTI is one token ID with an expiry.
type JTI struct {
	table.Row
	ID        string `dynamodbav:"jti"`
	ExpiresAt int64  `dynamodbav:"expires_at"`
}

// errReplay means that a single-use ID was used before.
var errReplay = errors.New("auth: this ID was used before")

// useOnce marks id as used. Of two callers at the same moment, exactly one
// succeeds. If the table fails, the caller must refuse the request.
func useOnce(ctx context.Context, t *table.Table[JTI], id string, now time.Time) error {
	err := t.Put(ctx, JTI{ID: id, ExpiresAt: now.Add(replayTTL).Unix()})
	if errors.Is(err, table.ErrConflict) {
		return errReplay
	}
	return err
}
