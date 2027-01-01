# Backend architecture

The Valet API is one Go binary, `cmd/valet`. It runs as a local HTTP server in
dev and as a Lambda behind API Gateway in AWS. The same `http.Handler` serves
both. Design details are in [`PLAN.md`](../../PLAN.md) sections 3 to 8. The tables are
described in [`data-model.md`](data-model.md).

Solid boxes exist today. Dashed boxes are planned.

## Components

```mermaid
flowchart TB
  classDef planned stroke-dasharray: 5 5,color:#777

  subgraph entry["cmd/valet"]
    main["main.go<br/>local server or Lambda"]
    routes["routes.go<br/>GET /healthz"]
    v1["internal/proxy<br/>POST /v1/proxy"]
    adminapi["internal/admin<br/>/cli/admin/secrets"]
  end

  ctl["valetctl"]

  config["internal/config<br/>env vars, deny by default"]

  subgraph vault["internal/vault"]
    secrets["Secrets<br/>create, rotate, list"]
    opener["Opener<br/>the only way to a value"]
    kp["KeyProvider"]
    ss["SecretStore"]
  end

  localkp["LocalKeyProvider<br/>dev only"]
  kmskp["KMSKeyProvider"]
  mem["MemStore<br/>in memory"]
  dynstore["DynamoStore"]

  kms["AWS KMS"]
  ddb[("DynamoDB Local in dev<br/>DynamoDB in AWS")]

  main --> config
  main --> routes
  routes --> v1
  routes --> adminapi
  v1 --> opener
  opener --> kp
  opener --> ss
  ctl --> adminapi
  adminapi --> secrets
  secrets --> kp
  secrets --> ss
  localkp -. implements .-> kp
  kmskp -. implements .-> kp
  mem -. implements .-> ss
  dynstore -. implements .-> ss
  kmskp --> kms
  dynstore --> ddb
```

`KeyProvider` and `SecretStore` are interfaces, so tests and local dev use
fakes, and AWS uses KMS and DynamoDB, with no other code changing.

`/cli/admin` has no login of its own. In AWS, API Gateway checks IAM in front
of it. On a dev machine it is mounted only when `VALET_ENV=dev` and
`VALET_LOCAL=1`, and it refuses any request that has an `Origin` header or a
`Host` that is not loopback, so a web page cannot reach it.

## Proxy request pipeline

Every `POST /v1/proxy` runs these steps in a fixed order. A failed step stops
the request with a `problem+json` error and writes an audit entry.

```mermaid
flowchart TB
  classDef planned stroke-dasharray: 5 5,color:#777

  req(["POST /v1/proxy"])

  subgraph who["Who is asking: internal/auth"]
    jwt["Verify access token"]:::planned
    dpop["Check DPoP proof"]:::planned
    revoke["Check revocation"]:::planned
    rate["Rate limit"]:::planned
  end

  subgraph what["What do they want"]
    parse["Parse placeholders<br/>internal/placeholder"]
    policy["Check policy<br/>internal/policy"]
    approval["Human approval if required<br/>internal/approval"]:::planned
  end

  subgraph doit["Do it safely"]
    ssrf["SSRF guard<br/>internal/ssrf"]
    decrypt["Decrypt secret<br/>internal/vault"]
    forward["Inject, forward, redact<br/>internal/proxy"]
  end

  audit["Audit<br/>internal/audit"]:::planned
  dest(["Destination API"])

  req --> jwt --> dpop --> revoke --> rate
  rate --> parse --> policy --> approval
  approval --> ssrf --> decrypt --> forward
  forward <--> dest
  forward --> audit
```

Until phase 5, a temporary dev client stands in for the identity steps. It is on
only when `VALET_DEV_CLIENT_TOKEN` is set in local dev.

Only `vault.Opener` can decrypt a value, and only `internal/proxy` holds one.
The admin API holds a `vault.Secrets`, which has no method that returns a value
(S1).

The response is scanned before it goes back. Every form in which a used key
could return is replaced: plain, URL-encoded, JSON-escaped, hex, and base64 at
any alignment, so `base64("user:KEY")` is found too (R1). Well-known key formats
are replaced as well (R2). A compressed response is refused, because it cannot
be scanned (R3).

The destination is reached only through `internal/ssrf`. It accepts `https` on
port 443 and rejects a host given as an IP address in any spelling. It looks
up DNS itself and refuses the request when any answer is in an internal range
(F2), including IPv4-mapped IPv6, NAT64, Teredo and 6to4 forms. It then dials
the exact address it checked while TLS verifies the certificate for the
original host name, so a changed DNS answer cannot redirect the connection
(F3). Redirects are not followed (F4), environment proxies are ignored and
timeouts are fixed (F5). There is no switch to turn the guard off.

## Secret storage

Secrets use envelope encryption. Each secret gets its own data key from the
`KeyProvider`. The value is sealed with AES-256-GCM under that key. The store
keeps only the ciphertext, the nonce and the encrypted data key. The data key
is bound to the secret's name, so a ciphertext moved to another name fails to
decrypt.

```mermaid
sequenceDiagram
  participant A as Admin API
  participant K as KeyProvider
  participant S as SecretStore

  A->>K: GenerateDataKey(name)
  K-->>A: data key, encrypted data key
  A->>A: AES-GCM seal value, zero data key
  A->>S: Put(ciphertext, nonce, encrypted data key)
```

## Local and AWS

| | Local (`make dev`) | AWS |
|---|---|---|
| Runtime | Host process on `127.0.0.1:8787` | Lambda (arm64) behind API Gateway |
| Keys | `LocalKeyProvider` | `KMSKeyProvider` |
| Store | `DynamoStore` on DynamoDB Local (`make run` uses `MemStore`) | `DynamoStore` on DynamoDB |
| Tables | Created at startup if missing | Owned by Terraform (phase 7) |
| Logs | JSON on stderr | CloudWatch |
