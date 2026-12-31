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
    cat["internal/catalog<br/>GET /v1/catalog"]
    adminapi["internal/admin<br/>/cli/admin/secrets"]
  end

  ctl["valetctl secret"]
  run["valetctl run<br/>internal/runner"]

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
  routes --> cat
  cat --> secrets
  routes --> adminapi
  v1 --> opener
  opener --> kp
  opener --> ss
  ctl --> adminapi
  run --> v1
  run --> cat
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
of it, and Valet refuses a request that arrives without that identity. On a dev
machine it is mounted only when `VALET_ENV=dev` and
`VALET_LOCAL=1`, and it refuses any request that has an `Origin` header or a
`Host` that is not loopback, so a web page cannot reach it.

## Local helper

`valetctl run` is a second program on the caller's machine. It never holds a
real key. The full design is in [`PLAN.md`](../../PLAN.md) section 6.3.

```mermaid
flowchart LR
  cmd["Command<br/>GITHUB_TOKEN={{secret:...}}"]

  subgraph helper["internal/runner, on 127.0.0.1"]
    connect["CONNECT proxy<br/>password for this run"]
    tls["End TLS with this run's CA<br/>catalog hosts only"]
  end

  valet["Valet<br/>/v1/proxy"]
  dest["Catalog host"]
  other["Any other host"]

  cmd -- HTTPS_PROXY --> connect
  connect -- "plain tunnel, never read" --> other
  connect --> tls
  tls -- "has a placeholder" --> valet
  tls -- "no placeholder" --> dest
  valet -- "real key" --> dest
```

- **The CA lives for one run.** Its key stays in memory, it is limited to the
  catalog hosts, and it lasts 24 h. A temp directory holds only its public
  certificate, next to the normal roots.
- **No fallback.** If Valet refuses or is down, the command gets an error. The
  helper never sends that request to the destination itself.

## Proxy request pipeline

Every `POST /v1/proxy` runs these steps in a fixed order. A failed step stops
the request with a `problem+json` error and writes an audit entry.

```mermaid
flowchart TB
  classDef planned stroke-dasharray: 5 5,color:#777

  req(["POST /v1/proxy"])

  subgraph who["Who is asking: internal/auth"]
    jwt["Verify access token"]
    dpop["Check DPoP proof"]
    revoke["Check revocation"]
    rate["Rate limit<br/>internal/ratelimit"]
  end

  subgraph what["What do they want"]
    parse["Parse placeholders<br/>internal/placeholder"]
    policy["Check policy<br/>internal/policy"]
    approval["Human approval if required<br/>internal/approval"]:::planned
  end

  subgraph doit["Do it safely"]
    audit["Audit: write the entry<br/>internal/audit"]
    ssrf["SSRF guard<br/>internal/ssrf"]
    decrypt["Decrypt secret<br/>internal/vault"]
    forward["Inject, forward, redact<br/>internal/proxy"]
  end

  result["Audit: add the result"]
  dest(["Destination API"])

  req --> jwt --> revoke --> dpop --> rate
  rate --> parse --> policy --> approval
  approval --> audit --> ssrf --> decrypt --> forward
  forward <--> dest
  forward --> result
```

The audit entry is written before anything is decrypted or sent. If that write
fails, the request is refused, so nothing can happen without a record. The status
and the latency are added afterwards. A denied request gets one entry too. A
caller that Valet could not identify only goes to the log, so strangers cannot
fill the table.

The rate limit counts per client and per minute. All instances share the counter.
Around the turn of a minute a client can send up to twice its limit in a short
time, which is fine for stopping a flood.

Only `vault.Opener` can decrypt a value, and only `internal/proxy` holds one.
The admin API holds a `vault.Secrets`, which has no method that returns a value
(S1).

The response is scanned before it goes back. Every form in which a used key
could return is replaced: plain, URL-encoded, JSON-escaped, hex, and base64 at
any alignment, so `base64("user:KEY")` is found too (R1). Well-known key formats
are replaced as well (R2). A compressed response is refused, because it cannot
be scanned (R3).

`internal/ssrf` is the only way out. It resolves the name itself, refuses the
host if any address is not public, and connects to the address it checked, so a
DNS answer that changes in between has no effect. `proxy.New` accepts only this
transport, and no setting switches it off. The URL is checked while the request
is parsed. The addresses can only be checked at connect time, which is after the
key was decrypted, but still before anything is sent.

## Client identity

Each client has its own Ed25519 key pair, made on its own machine by `valetctl
client create`. Valet stores only the public key.

```mermaid
sequenceDiagram
  participant C as Client (sdk/go)
  participant V as POST /v1/token
  participant D as DynamoDB

  C->>C: sign an assertion, valid 60 s
  C->>V: client_assertion
  V->>D: get the client and its public key
  V->>V: check signature, iss, sub, aud, exp
  V->>D: conditional put of the jti (single use)
  V-->>C: access token, 10 minutes, bound to the key
```

An access token names the client (`sub`), its key (`cnf.jkt`) and its
`token_version` (`tv`). Valet reads the client again on every request, so a
revoked client is cut off on its very next call.

A token alone gets a `401`. Every request, `/v1/token` included, also carries a
DPoP proof (RFC 9449): a small JWT that the client signs for that one request.

| Claim | Must be |
|---|---|
| `jwk` header | The key the token is bound to |
| `htm`, `htu` | The method, and `VALET_PUBLIC_URL` plus the path. The `Host` header is never used, because the caller controls it |
| `ath` | The hash of the access token |
| `iat` | Within 60 s |
| `jti` | New. It is stored for 5 minutes with a conditional put, so of two copies exactly one gets through |

The `jti` is stored last, after every other check, so a bad proof cannot use one
up. If DynamoDB does not answer, the request is refused.

## Dashboard login

`internal/login` signs the owner in with GitHub. It is on only if
`VALET_DASHBOARD_URL` is set.

```mermaid
sequenceDiagram
  participant B as Browser
  participant V as Valet (api.)
  participant G as GitHub

  B->>V: GET /auth/github/login
  V-->>B: login cookie (state, PKCE verifier), go to GitHub
  B->>G: sign in
  G-->>B: back to Valet with a code and the state
  B->>V: GET /auth/github/callback
  V->>V: state matches the cookie and is new
  V->>G: code, client secret, PKCE verifier
  G-->>V: token with no scopes
  V->>G: who is this?
  V->>V: numeric ID is the owner's, forget the token
  V-->>B: session cookie, go to the dashboard (app.)
```

- **The session cookie** is random, `HttpOnly`, `Secure`, `SameSite=Strict` and
  has the `__Host-` prefix. Only its hash is stored. A session ends after an hour
  without use, and always after 12 hours.
- **The login cookie** is `SameSite=Lax`, because a Strict one is not sent when
  GitHub sends the browser back.
- **A change** needs the exact `Origin` of the dashboard and the session's CSRF
  token. Reads change nothing, so they need neither.
- **Without a passkey** the dashboard can read, and revoke a client. Every other
  change is refused with `passkey_required` before the handler runs.

The same handlers serve `/admin` and `/cli/admin`. Only the check in front of them
differs.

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
| Tables | Created at startup if missing | Created by Terraform from `infra/tables.json` |
| `/cli/admin` | No login, loopback only | AWS IAM, checked by API Gateway and again by Valet |
| Logs | JSON on stderr | CloudWatch |

`internal/awslambda` turns an API Gateway event into a normal `http.Request`, so
the same handler runs in both places. An answer over Lambda's 6 MB limit becomes
a clear `502`. How to deploy is in [`infra/README.md`](../../infra/README.md).
