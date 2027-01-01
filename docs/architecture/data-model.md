# Data model

Valet keeps everything in DynamoDB (on-demand). Locally that is DynamoDB Local
from `docker-compose.yml`. The source of truth is [`PLAN.md`](../../PLAN.md)
section 4. `valet_secrets`, `valet_clients`, `valet_jti_denylist`,
`valet_dpop_replay` and `valet_admin` exist today. The others are added in the
phase that needs them.

All tables are prefixed `valet_`. Tables marked TTL expire items through the
`expires_at` attribute (epoch seconds), so nothing needs a cleanup job.

## Tables

```mermaid
erDiagram
  SECRETS {
    string name PK
    bytes ciphertext
    bytes nonce "12 bytes"
    bytes encrypted_data_key
    int version
    int revision "optimistic lock"
    string fingerprint "last 4 chars"
    map policy "hosts, routes, allowed_in, approval_routes"
    map previous_version "kept 24 h after rotation"
    time created_at
    time rotated_at
    time last_used_at
  }
  CLIENTS {
    string client_id PK
    string name
    int revision "optimistic lock"
    bytes public_key "Ed25519"
    string jkt "JWK thumbprint"
    map scope "secrets, routes, rate_limit_per_min"
    string status "active or disabled"
    int token_version "bump to kill live tokens"
    time created_at
    time last_seen_at
  }
  APPROVALS {
    string approval_id PK
    string client_id
    string request_hash "SHA-256"
    string status "pending, approved, denied, used"
    time decided_at
    int expires_at "TTL 15 min"
  }
  AUDIT {
    string client_id PK
    string ts_request_id "SK: ts#request_id"
    list secret_names
    string method
    string host
    string path
    string decision
    int upstream_status
    int latency_ms
    string source_ip
    int expires_at "TTL 90 days"
  }
  RATELIMIT {
    string client_minute PK "client_id#minute"
    int count "atomic ADD"
    int expires_at "TTL 2 min"
  }
  JTI_DENYLIST {
    string jti PK "revoked access token"
    int expires_at "TTL: token expiry"
  }
  DPOP_REPLAY {
    string jti PK "seen DPoP proof"
    int expires_at "TTL 5 min"
  }
  ADMIN {
    string id PK "VALET_SIGNING_KEY for now"
    bytes ciphertext "sealed token signing key"
    int expires_at "TTL, for sessions in phase 8"
  }

  CLIENTS }o--o{ SECRETS : "scope lists"
  CLIENTS ||--o{ APPROVALS : "waits on"
  CLIENTS ||--o{ AUDIT : "is logged in"
  CLIENTS ||--o{ RATELIMIT : "is counted in"
```

`JTI_DENYLIST` and `DPOP_REPLAY` hold token IDs, not client IDs, so they link
to clients only through the tokens. `ADMIN` holds single records of different
kinds, told apart by their `id`.

## One proxy request

Each `POST /v1/proxy` touches the tables in pipeline order. Any failure stops
the request, and the audit write still happens.

| Step | Table | Operation |
|---|---|---|
| Token check (A3) | `valet_clients`, `valet_jti_denylist` | Get: status, `token_version`, revoked `jti` |
| DPoP replay (A4) | `valet_dpop_replay` | Conditional put, fails if the `jti` exists |
| Rate limit (A5) | `valet_ratelimit` | Atomic `ADD` on `client_id#minute` |
| Approval (H1) | `valet_approvals` | Get, then mark `used` |
| Decrypt | `valet_secrets` | Get the sealed record |
| Audit (L1) | `valet_audit` | Put one entry, never values or bodies |

## Design choices

- **One table per kind of record**, not single-table design. Easier to read
  and debug; the extra tables cost nothing at one owner's scale.
- **TTL does the cleanup** for replay IDs, rate-limit windows, approvals,
  sessions and old audit rows.
- **DynamoDB gives the atomic steps.** A conditional put blocks DPoP replay and
  an atomic `ADD` enforces the rate limit, safe across concurrent Lambdas with
  no locks in Go.
- **Revoke is one write.** Bumping a client's `token_version` invalidates
  every live token, because each token carries a `tv` claim (A3).
- **Values are stored only sealed.** Each data key is bound to
  `{"app":"valet","secret":"<NAME>"}` (S3), so a ciphertext copied to another
  record fails to decrypt. In Go, `vault.SecretRecord` mirrors
  `valet_secrets`, and `vault.SecretMeta` is its view with no value fields
  (S1).

- **Reads are strongly consistent.** A deleted or rotated secret must stop
  working at once, so Valet never reads a stale replica. At this scale the
  extra read cost does not matter.
- **Saves are conditional.** Each record has a `revision` that goes up on every
  save, and a save fails if the stored one has moved on. Two changes at the same
  moment cannot silently undo each other.
- **One client per key.** A client's ID comes from its public key, so the same
  key cannot be registered twice, and a revoked key cannot come back.
- **The token signing key is a sealed secret** under the reserved name
  `VALET_SIGNING_KEY`. The first request that needs it creates it with a
  conditional put, so two instances can never end up with two keys.
- **`List` never fetches sealed values.** It uses a projection of the display
  fields, so a bug in the list handler has no ciphertext to leak.

## Trade-offs and open decisions

- **Secret names are permanent.** `name` is the key and is bound into the
  encryption context, so a rename is a new secret plus a delete.
- **Audit across all clients needs a GSI** or a daily rollup item per client,
  because `valet_audit` is keyed by client. Decided in phase 6.
- **About six DynamoDB calls per proxied request.** Cheap and fast enough, but
  each one can fail, and a failure rejects the request (deny by default).
