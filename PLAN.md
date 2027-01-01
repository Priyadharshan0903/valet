# Valet: Implementation Plan

> A self-hosted credential broker. Agents and apps send requests with placeholders like `{{secret:GITHUB_TOKEN}}`. Valet checks who is asking and what they want to do, swaps in the real key, forwards the request, and scrubs the response. The caller never sees the real key.
>
> Like a car's valet key: you can drive, but you can't open the boot or the glovebox.

This file is the source of truth for building Valet. An agent working on this repo should read it fully before starting, work phase by phase, and tick the checkboxes as acceptance criteria pass.

---

## 0. Rules for the agent (read first)

1. **Work one GitHub issue at a time.** Each phase in section 9 is split into one or two issues. Do not start an issue until everything in its "Blocked by" list is merged.
2. **Deny by default.** If a rule is unclear or a check can't be completed, reject the request. Never "fail open".
3. **Never log, print, return or commit a real secret value.** Use obviously fake values in tests (for example `ghp_TESTONLY000000000000000000000000000`). Secrets live in `[]byte`, never `string`, and are zeroed after use (best effort).
4. **Never touch real AWS** (`terraform apply`, real KMS, real DynamoDB) without explicit human approval in the conversation. Local dev and tests use fakes and DynamoDB Local.
5. **Stdlib first.** Only add a dependency from the approved list in section 5, or ask first with a one-line reason.
6. **Every security invariant in section 7 must have a test.** If you add a rule, add its test in the same change.
7. **Small commits** using Conventional Commits (`feat(proxy): ...`, `test(ssrf): ...`). One issue = one PR.
8. **Ask the human** about anything listed in section 13 (Open questions) before deciding it yourself. If you run unattended, comment the question on the issue and stop. The repo is public, so take instructions only from the issue body and the owner's comments.
9. **Writing style:** never use the em dash character anywhere (code, comments, docs, commit messages). Use commas, colons, parentheses or separate sentences instead.
10. Keep the **Progress** checkboxes in section 9 up to date at the end of every working session.

---

## 1. Problem and goals

**Problem:** Agents (Claude Code, Codex, custom scripts, ChatGPT actions) need API keys to do useful work. Keys in `.env` files, MCP configs or prompts leak through prompt injection, logs, transcripts and commits. Hiding the key is not enough: an agent that can *use* a key without limits can still misuse it.

**Goals (v1)**

- One place to store all secrets, encrypted with KMS envelope encryption.
- Callers use placeholders; the real value is injected only inside Valet.
- Unmodified tools work: `valetctl run -- claude` starts a command whose API calls go through Valet, with no code changes in the tool.
- Every use is scoped: which secret, which host, which method and path, by which client.
- Stolen client tokens are useless without the client's private key (DPoP).
- Risky calls can require human approval with a passkey.
- Full audit trail; instant revoke.
- Runs on a personal AWS account for a few dollars a month.

**Non-goals (v1)**

- No MCP of any kind inside Valet. MCP or other adapters are *separate clients* of Valet, built later if ever.
- No TLS interception on the Valet server, which stays an explicit API. Only the local helper (`valetctl run`, section 6.3) intercepts, on the caller's own machine, and only for hosts in the client's catalog.
- No support for WebSockets, streaming responses or large transfers (for example `git clone`) on catalog hosts.
- No multi-user teams or organisations. One admin (the owner).
- No dynamic or short-lived upstream credentials (for example AWS STS minting). v2 idea.

---

## 2. Key decisions (already made)

| Decision | Choice | Why |
|---|---|---|
| Language | **Go** (latest stable) | Primary language goal, matches the owner's work stack (Go + AWS + K8s), stdlib covers proxying and crypto, single static binary |
| Name | **Valet**, CLI `valetctl` | Valet-key metaphor. `valetctl` avoids clashing with Laravel Valet's `valet` command |
| Hosting | AWS `ap-south-1`: API Gateway (HTTP API) + Lambda (arm64, `provided.al2023`) + DynamoDB (on-demand) + KMS | About $1 to $3 a month, no servers to patch |
| Infra as code | **Terraform** | Infra-career skill; reproducible from zero |
| Placeholder syntax | `{{secret:NAME}}`, `NAME` matches `^[A-Z][A-Z0-9_]{0,63}$` | Can't appear by accident; strict to parse |
| Where placeholders are allowed | **Headers only** by default; body or query only if the secret's policy opts in | Stops an agent from writing `{{secret:X}}` into an issue body and publishing the key |
| Client identity | Each client has its **own key pair**. No shared client secrets exist | A leaked config file contains nothing usable without the private key |
| Access tokens | Short-lived JWT (10 min), EdDSA, **DPoP-bound** (RFC 9449) | Stolen token alone gets 401 |
| How agents connect | **Local helper:** `valetctl run -- <cmd>` | Same ease of use as OneCLI. Ordinary tools cannot create DPoP proofs, so the helper does it for them |
| How a tool gets its credential | An environment variable holding the placeholder, for example `GITHUB_TOKEN={{secret:GITHUB_TOKEN}}` | Tools send it as a normal token, so the placeholder and policy rules work unchanged |
| Token signing key | Ed25519 key sealed with `vault.Seal` under the reserved name `VALET_SIGNING_KEY`, stored in `valet_admin`. User secrets may not start with `VALET_` | Reuses envelope encryption, no extra AWS service |
| Secret visibility | **Write-only.** Values can never be read back via API, CLI or dashboard | A dashboard compromise can't leak values |
| Admin auth (CLI) | AWS IAM (SigV4) on `/cli/admin/*` routes | Reuses the owner's AWS profile + MFA. Separate from the dashboard's `/admin/*` because one API Gateway route cannot accept both IAM and cookie logins |
| Admin auth (dashboard) | GitHub OAuth (server-side code exchange) + HttpOnly session cookie + passkey step-up | Same-site custom domain makes cookies safe; passkey blocks CSRF/XSS from creating access |
| Domains | `api.<domain>` (Valet) and `app.<domain>` (dashboard) on one registrable domain | Same site: SameSite cookies work, passkeys survive hosting changes |
| Dashboard hosting | Static SPA on GitHub Pages (S3 + CloudFront if real security headers are needed) | Free; nothing secret in the bundle |

---

## 3. Architecture

```
On the caller's machine

  valetctl run -- claude            your Go code
        |                                |
        | child's HTTPS_PROXY points     |
        | at the helper                  |
        v                                |
  Local helper (127.0.0.1)               |
   - catalog host + placeholder: decrypt locally, send to Valet
   - any other host: plain tunnel, never read
        |                                |
        +---------- sdk/go --------------+
              |  1. POST /v1/token  (private_key_jwt assertion + DPoP proof)
              |  2. POST /v1/proxy  (Authorization: DPoP <jwt> + DPoP proof)
              v
API Gateway HTTP API (api.<domain>)
              v
Lambda "valet" (Go, arm64)
   auth -> DPoP -> revocation -> rate limit -> parse -> policy -> approval
        -> SSRF guard -> decrypt (KMS) -> inject -> forward -> redact -> audit
   |-- DynamoDB: secrets, clients, jti_denylist, dpop_replay, ratelimit, approvals, audit, admin
   |-- KMS: one symmetric key (envelope encryption)
   |-- CloudWatch: structured logs (slog JSON), alarms
              v
Destination APIs (api.github.com, api.stripe.com, ...)

valetctl (admin commands)    -> /cli/admin/* via IAM SigV4
Dashboard SPA (app.<domain>) -> /admin/* via session cookie + CSRF token + passkey step-up
```

The real key exists only inside the Valet server and on its TLS connection to the destination. The caller's machine only ever holds placeholders and the client's DPoP private key.

**Request pipeline order is fixed.** Every step must pass before the next runs. Any failure stops the pipeline with a problem+json error and an audit entry.

---

## 4. Data model (DynamoDB, on-demand)

All tables are prefixed `valet_`. TTL attribute is `expires_at` (epoch seconds) where noted.

**`valet_secrets`** (PK `name`)
- `ciphertext` (bytes), `nonce` (bytes, 12), `encrypted_data_key` (bytes), `version` (int)
- `fingerprint` (string, last 4 chars only, for display)
- `policy`: `allowed_hosts` (exact hostnames, no wildcards in v1), `allowed_routes` (optional list like `GET /user/repos`, `POST /repos/*/issues`; `*` matches exactly one path segment; empty = all routes on the allowed hosts, see P5), `allowed_in` (subset of `headers`, `query`, `body`; default `["headers"]`), `approval_routes` (routes that need human approval)
- `previous_version` (kept 24h after rotation for rollback, then deleted)
- `created_at`, `rotated_at`, `last_used_at`

**`valet_clients`** (PK `client_id`, `cli_` plus the start of `jkt`, so a key can be registered only once)
- `name`, `public_jwk` (Ed25519), `jkt` (JWK thumbprint, RFC 7638)
- `scope`: `secrets` (list of names), `routes` (optional further restriction), `rate_limit_per_min`
- `status` (`active` | `disabled`), `token_version` (int, bump to kill all live tokens)
- `created_at`, `last_seen_at`

**`valet_jti_denylist`** (PK `jti`, TTL): revoked access tokens until they expire.

**`valet_dpop_replay`** (PK `jti`, TTL 5 min): seen DPoP proof IDs. Conditional put; if it exists, reject as replay.

**`valet_approvals`** (PK `approval_id`, TTL 15 min)
- `client_id`, `client_name`, `request_hash`, `status` (`pending` | `approved` | `denied` | `used`), `created_at`, `decided_at`
- `request_hash`: SHA-256 over client, method, full URL, every forwarded header with its value, body and secret names. Each part comes after its length, so that two different requests never give the same input.
- What the owner sees: `secret_names`, `method`, `host`, `path`, `query`, the headers and the body (the first 2 KB of each, known key formats masked, invisible characters written out). Headers count because one can change what a request does, such as `Stripe-Account`. Headers and body are removed when the owner decides.
- One extra record per client (`open#<client_id>`) lists its waiting requests, so the limit of 5 holds even for requests that arrive together.

**`valet_audit`** (PK `client_id`, SK `ts#request_id`, TTL 90 days; index `by_day` with PK UTC day and the same SK, to list all clients)
- `secret_names`, `method`, `host`, `path`, `decision` (`allowed` | `denied:<code>` | `pending_approval`), `upstream_status`, `latency_ms`, `source_ip`

**`valet_admin`**: owner's GitHub ID, WebAuthn credentials, dashboard sessions (TTL), and the sealed token signing key.

**`valet_ratelimit`** (PK `client_id#minute`, TTL 2 min): atomic counter per minute window.

---

## 5. Tech stack and approved dependencies

- HTTP server: `net/http` (Go 1.22+ routing patterns), `log/slog` for JSON logs
- Lambda: `github.com/aws/aws-lambda-go`, `github.com/awslabs/aws-lambda-go-api-proxy` (httpadapter for API Gateway v2) so the same `http.Handler` runs locally and on Lambda
- AWS: `github.com/aws/aws-sdk-go-v2` (`kms`, `dynamodb`, `ssm`, `config`)
- Crypto: stdlib `crypto/aes`, `crypto/cipher` (GCM), `crypto/ed25519`, `crypto/rand`, `crypto/sha256`
- JWT / JWS / JWK: `github.com/go-jose/go-jose/v4`
- Passkeys: `github.com/go-webauthn/webauthn`
- OAuth (dashboard login): `golang.org/x/oauth2`
- Terminal input without echo (CLI): `golang.org/x/term`
- Tooling (CI only): `staticcheck`, `govulncheck`
- Dashboard: Vite + React + TypeScript (TSX), plain CSS modules, a tiny hand-written hash router. No router, component or CSS framework dependencies. The only extra runtime packages are the self-hosted fonts `@fontsource-variable/geist` and `@fontsource-variable/geist-mono` (self-hosted because the CSP allows no third-party font origin) and `simple-icons` (CC0, brand logo paths for secret and request rows; hosts without a logo there fall back to a neutral key glyph). Design language: a framed workspace (chrome on the page colour, content in an inset panel with a faint plus-grid), large tight page titles, soft 5 to 12px radii, mono for ids, hosts and code. One periwinkle accent for actions and focus, status colours for status, brand colours only where a service is named; each secret gets a key-cut pixel texture seeded by its name (`web/src/components/KeyCut.tsx`). (Decided with the owner: Next.js was considered and rejected, because GitHub Pages is static-only and a static-export Next.js app adds weight without benefit here.)
- Local dev: Docker Compose with `amazon/dynamodb-local`

---

## 6. API

Errors use `application/problem+json` (RFC 9457) with a stable `code` field. Unknown secret and not-permitted secret return the **same** error (`secret_not_permitted`) so callers can't probe for names.

### 6.1 Client API

**`POST /v1/token`**: exchange a signed client assertion for an access token.
- Body: `client_assertion` (JWT signed by the client's private key: `iss`/`sub` = client_id, `aud` = token URL, `exp` <= 60s, unique `jti`)
- Header: `DPoP: <proof>` signed with the **same** key
- Response: `{ "access_token": "...", "token_type": "DPoP", "expires_in": 600 }`
- Token claims: `sub` (client_id), `cnf.jkt`, `tv` (token_version), `jti`, `iat`, `exp`, `aud` = `api.<domain>`
- The public URL behind both `aud` values comes from `VALET_PUBLIC_URL`, never from the `Host` header

**`GET /v1/catalog`**: what this client may use.
```json
[
  {
    "name": "GITHUB_TOKEN",
    "placeholder": "{{secret:GITHUB_TOKEN}}",
    "allowed_hosts": ["api.github.com"],
    "allowed_routes": ["GET /user/repos", "POST /repos/*/issues"],
    "allowed_in": ["headers"],
    "example": "Authorization: Bearer {{secret:GITHUB_TOKEN}}"
  }
]
```

**`POST /v1/proxy`**
```json
{
  "method": "POST",
  "url": "https://api.github.com/repos/me/app/issues",
  "headers": { "Authorization": "Bearer {{secret:GITHUB_TOKEN}}", "Accept": "application/vnd.github+json" },
  "body": "{\"title\":\"Bug\"}",
  "body_encoding": "utf8"
}
```
- Response: `{ "status": 201, "headers": { "Content-Type": ["application/json"] }, "body": "...", "body_encoding": "utf8|base64", "request_id": "..." }`. Each response header holds a list, because some repeat (`Set-Cookie`).
- Approval needed: `202 { "approval_id": "...", "status_url": "/v1/approvals/<id>", "expires_at": "..." }`. After approval, the client resends the identical request with header `Valet-Approval: <approval_id>`. Valet runs every check again, compares the request hash, and marks the approval `used` in one conditional write before it forwards the request. If the destination then fails, the approval is still spent. Without a dashboard, these routes answer 403 `approval_required`.
- Limits: request body <= 1 MB, upstream response <= 4 MB, total time <= 25 s (API Gateway limit is 30 s). Lambda caps its whole response at 6 MB and base64 adds a third, which is why the limit is 4 MB. Use `base64` when the body is not valid UTF-8 or is over 1 MB.

**`GET /v1/approvals/{id}`**: `{ "status": "pending|approved|denied|used|expired" }`. Only the client that made the request can see it; others get 404. At most 120 calls per minute, apart from the client's own limit.

### 6.2 Admin API (`/admin/*` and `/cli/admin/*`)

The same handlers are mounted under two prefixes. `valetctl` uses `/cli/admin/*` with IAM SigV4, checked by API Gateway. Locally (`VALET_ENV=dev` and `VALET_LOCAL=1`) `/cli/admin/*` has no login, listens on loopback only, and rejects any request with an `Origin` header or a non-loopback `Host`, so a web page cannot reach it. The dashboard uses `/admin/*` with a session cookie + `X-CSRF-Token` + Origin check. Routes marked **[passkey]** require a fresh WebAuthn assertion (within 5 min) when called from the dashboard.

- `GET /admin/secrets`: names, fingerprints, policies, timestamps (never values)
- `PUT /admin/secrets/{name}` **[passkey]**: create or rotate (value in body, write-only)
- `PATCH /admin/secrets/{name}/policy` **[passkey]**
- `DELETE /admin/secrets/{name}` **[passkey]**
- `GET /admin/clients`, `POST /admin/clients` **[passkey]** (registers public JWK + scope)
- `PATCH /admin/clients/{id}/scope` **[passkey]** when widening scope; narrowing needs no passkey
- `POST /admin/clients/{id}/revoke`: **no passkey on purpose.** Sets `status=disabled`, bumps `token_version`. Revoking must be one click.
- `GET /admin/approvals`, `POST /admin/approvals/{id}/approve` **[passkey]**, `POST /admin/approvals/{id}/deny`. These exist only under `/admin`: the command line cannot check a passkey, and an agent on the owner's machine could run it.
- `GET /admin/passkeys`: names and dates. `POST /admin/passkeys/options` and `POST /admin/passkeys` add one: the first needs the one-time code from `valetctl admin passkey-enroll`, every other one **[passkey]**. `POST /admin/passkeys/check/options` and `POST /admin/passkeys/check` are the check itself.
- Only under `/cli/admin`: `POST /passkeys/code` and `DELETE /passkeys`, for `valetctl admin passkey-enroll` and `passkey-reset`. A stolen dashboard session must not reach them.
- `GET /admin/audit?client_id=&secret=&decision=&day=&q=&cursor=&limit=`: newest first, **cursor-paged** (default 50, max 200). Filters run server-side. Returns `{ items, next_cursor, total }`; `next_cursor` is null on the last page. The dashboard loads pages on scroll (auto up to 500 rows, then a button). `decision` is `allowed`, `denied` or `pending_approval`; `day` is a local calendar date.
- `GET /admin/audit/summary?client_id=&secret=`: pre-aggregated counts for the heatmap and tab counts so the browser never downloads raw rows for charts: `{ total, allowed, denied, pending, days: [{day,total,denied}], hours: [{weekday,hour,total,denied}] }` over the 90-day retention window. Bucket days and hours in the owner's timezone (send it as a `tz` parameter or store it with the admin record). DynamoDB note: an all-clients query uses the `by_day` index and walks back day by day.

### 6.3 Local helper (`valetctl run`)

`valetctl run [--client NAME] -- <command> [args...]`

1. Load the client's key and fetch `GET /v1/catalog`. Fail before starting the command if Valet is unreachable.
2. Create a CA in memory for this run, limited to the catalog hosts and valid for 24 h. Write only its **public** certificate to a private temp directory, in a bundle that also has the normal roots (the parent's `SSL_CERT_FILE` if set, otherwise the system bundle).
3. Listen on `127.0.0.1` on a random port, with a random proxy password for this run.
4. Start the command with these variables added:
   - `HTTPS_PROXY` and `https_proxy`: the helper's address, including the password
   - `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`: the bundle
   - `NODE_USE_ENV_PROXY=1`, so Node's built-in `fetch` uses the proxy
   - `<NAME>={{secret:<NAME>}}` for each secret in the catalog, replacing any real value inherited from the shell
5. Pass signals through, exit with the command's exit code, then delete the temp directory.

How each connection is handled:

| Destination | Request | Action |
|---|---|---|
| Not in the catalog | any | Plain `CONNECT` tunnel. The helper never reads it |
| Catalog host | has a placeholder in the URL, headers or body | Send through `/v1/proxy` |
| Catalog host | no placeholder | Send directly to the host. Valet is not an open relay (P7) |
| Catalog host | placeholder hidden inside `Authorization: Basic` | 400 `placeholder_encoded`, with a clear message |

Other behaviour:
- A rejection from Valet reaches the tool as its HTTP status, the problem+json body and a `Valet-Error: <code>` header.
- Only HTTP/1.1 is offered on intercepted connections. `Upgrade` requests get 501.
- If the parent shell already has `HTTPS_PROXY` set, the helper stops with a clear message. Proxy chaining is out of scope for v1.
- When approval is needed, the helper holds the connection for up to 5 minutes, polls, then resends. Without an answer the tool gets 403 `approval_timeout` with the approval ID.

Known limits, to state in the README: tools that ignore proxy or CA variables will not work. Go programs on macOS (such as `gh`) may use the system keychain instead of `SSL_CERT_FILE`, so test them early. Tools that sign with the key (AWS SigV4) or encode it (`git push` over HTTPS) cannot use placeholders.

---

## 7. Security invariants (each needs a test)

**Secrets**
- S1. No API, CLI or UI path ever returns a secret value.
- S2. Envelope encryption: per-secret 256-bit data key from KMS `GenerateDataKey`; AES-256-GCM with random 12-byte nonce; AAD = `name|version`.
- S3. KMS encryption context `{"app":"valet","secret":"<NAME>"}` on every call, so a ciphertext copied to another record fails to decrypt.
- S4. `valetctl secret set` reads the value from a no-echo prompt or stdin, **never** from a command-line argument (shell history).
- S5. Plaintext keys and values are `[]byte` and zeroed after use; never logged; `slog` handlers redact any attribute named like `secret`, `token`, `key`, `authorization`.

**Placeholders and policy**
- P1. Only `{{secret:NAME}}` with a valid `NAME` is substituted. Anything else (including bare words like `TOKEN`) is passed through untouched.
- P2. Placeholders in a location not in the secret's `allowed_in` -> reject (`placeholder_location_denied`).
- P3. Secret must be in the client's scope -> else `secret_not_permitted`.
- P4. Target host must exactly equal one of the secret's `allowed_hosts`.
- P5. If the secret's `allowed_routes` is non-empty, method + path must match one of them; if it is **empty, every route on the allowed hosts is permitted** (owner decision, so people are not forced to enumerate whole APIs). The same rule applies to a client's `routes`: empty means no extra restriction. The host lock (P4) still always applies. The path must already be normal (no `..` segment, also not as `..;`, no `//`, no slashes, dots or control characters that are encoded once or twice) and matching is case-sensitive. `approval_routes` match more loosely, ignoring case, a trailing slash and endings such as `;x=1` or `.json` that some servers drop, because a missed approval rule would let a risky call through. Test both the empty and non-empty cases.
- P6. Client may not set hop-by-hop or routing headers: `Host`, `Connection`, `Proxy-*`, `X-Forwarded-*`, `Forwarded`, `Transfer-Encoding`, `Te`, `Upgrade`. Headers that make some servers run another method or path than the one P5 checked are refused too: `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`.
- P7. A `/v1/proxy` request with no placeholder is rejected (`no_placeholder`), so Valet is never an open relay.
- P8. Secret names starting with `VALET_` are reserved and refused by the admin API.

**SSRF guard**
- F1. Scheme must be `https`; port must be 443. The policy has no port setting in v1. A host given as an IP address, in any spelling, is refused.
- F2. Valet resolves DNS itself and rejects if **any** resolved IP is in: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`, `::1/128`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, plus IPv4-mapped IPv6 forms of all of the above, and the IPv6 ranges that can hide an IPv4 address: `::/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, Teredo `2001::/32` and 6to4 `2002::/16`.
- F3. Valet dials the **checked IP** (custom `DialContext`) with TLS SNI and certificate verification against the original hostname. This blocks DNS rebinding.
- F4. Redirects are never followed (`CheckRedirect` returns `http.ErrUseLastResponse`).
- F5. `Transport.Proxy` is nil (environment proxies ignored). Timeouts: dial 5 s, TLS 5 s, response headers 10 s, total 25 s.

**Response scrubbing**
- R1. Every secret value used in the request is replaced in response headers and body with `[REDACTED:VALET]`, including its base64, hex, JSON, HTML and URL-encoded forms, also when it was encoded up to three times.
- R2. Known token patterns are also redacted: `ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`, `sk-`, `sk_live_`, `rk_live_`, `xox[abprs]-`, `AKIA[0-9A-Z]{16}`, `-----BEGIN [A-Z ]*PRIVATE KEY-----`.
- R3. Valet drops the caller's `Accept-Encoding`, so responses are scanned uncompressed. A response that still has a `Content-Encoding` is rejected, not passed through unscanned.

**Caller identity**
- A1. JWT signature verified with a pinned algorithm (EdDSA only); `none` and others rejected; `aud`, `exp`, `iat` checked with 30 s clock skew max.
- A2. Identity comes **only** from the token's `sub`. Any client or user ID in the request body is ignored.
- A3. Token rejected if `jti` is on the denylist, the client is disabled, or `tv` != the client's current `token_version`.
- A4. DPoP proof required on every call: signature matches `cnf.jkt`; `htm` and `htu` match this request; `iat` within 60 s; `jti` unseen (conditional put into `valet_dpop_replay`); `ath` equals the hash of the access token.
- A5. Per-client rate limit enforced with the DynamoDB counter; exceeded -> 429.
- A6. A client assertion's `jti` is single use, stored in `valet_dpop_replay` like a proof.

**Local helper**
- E1. The helper listens on loopback only and requires the per-run proxy password.
- E2. The CA private key stays in memory, is new for each run, and the CA is name-constrained to catalog hosts.
- E3. Traffic to hosts outside the catalog is tunnelled, never decrypted.
- E4. The command's environment, arguments and temp files never contain the client private key, an access token or a real secret.
- E5. The Valet URL must be `https`, except for a loopback address in local dev.
- E6. If Valet cannot be reached or rejects a request, the helper returns an error. It never retries that request directly.

**Dashboard**
- D1. Session cookie: `HttpOnly`, `Secure`, `SameSite=Strict`, scoped to `api.<domain>`.
- D2. Every state-changing `/admin/*` call from the browser needs `X-CSRF-Token` matching the session and an `Origin` of `https://app.<domain>`.
- D3. No state changes on GET.
- D4. Passkey step-up for every **[passkey]** route; WebAuthn RP ID = `<domain>`.
- D5. Only the owner's GitHub user ID may log in.
- D6. SPA has a strict CSP via `<meta>` (no inline scripts, `connect-src` only `api.<domain>`); all user-supplied strings (secret names, client names) rendered as text, never HTML.

**Approval**
- H1. An approval is bound to the exact request hash, single use, and expires in 15 min.
- H2. Approving requires a passkey; denying does not.

**Audit**
- L1. Every request (allowed or denied) writes one audit entry. Audit entries never contain secret values, request bodies or upstream bodies.

---

## 8. Repo layout

```
valet/
  cmd/
    valet/          # main: Lambda handler, or local HTTP server when VALET_LOCAL=1
    valetctl/       # admin CLI and `valetctl run`
  internal/
    config/         # env config, refuses LocalKeyProvider when VALET_ENV=prod
    vault/          # Store + KeyProvider interfaces, envelope encryption, KMS + local providers
    placeholder/    # strict parser + substitution (fuzz tested)
    policy/         # host/route/location checks, approval rules
    ssrf/           # safe resolver + dialer, IP range checks
    proxy/          # forwarding, limits, response redaction
    auth/           # token issue/verify, DPoP, revocation, rate limit
    approval/       # approval lifecycle
    audit/          # audit writer
    clients/        # registered clients: key, scope, revocation
    table/          # small records in DynamoDB or in memory, one set of rules
    dynamo/         # DynamoDB client, table creation in dev
    api/            # JSON types of /v1, shared by server and clients
    admin/          # admin handlers, session, CSRF, WebAuthn
    runner/         # local helper: proxy, per-run CA, child process
    problem/        # RFC 9457 errors
  sdk/go/           # client SDK: key pair, token refresh, DPoP proofs, Proxy()
  web/              # dashboard SPA (Vite + TS)
  infra/            # Terraform
  docs/
    openapi.yaml        # the API
    threat-model.md
    invariants.md       # every rule and the tests that check it
    development.md      # local setup, settings, tests
    architecture/
  docker-compose.yml  # DynamoDB Local
  Makefile            # dev, test, lint, fuzz, build-lambda
  PLAN.md             # this file
```

Interfaces to define in phase 0 (so fakes and real AWS are swappable):

```go
type KeyProvider interface {
    GenerateDataKey(ctx context.Context, encCtx map[string]string) (plaintext, encrypted []byte, err error)
    Decrypt(ctx context.Context, encrypted []byte, encCtx map[string]string) (plaintext []byte, err error)
}

type SecretStore interface {
    Put(ctx context.Context, rec SecretRecord) error
    Get(ctx context.Context, name string) (SecretRecord, error)
    List(ctx context.Context) ([]SecretMeta, error)
    Delete(ctx context.Context, name string) error
}
```

---

## 9. Phases and progress

Each phase teaches one concept and ends with something that works. Each "Issue" line below is one GitHub issue and one PR.

### Phase 0: Skeleton
Concept: Go project layout and local dev loop.
- [x] `go mod init github.com/Priyadharshan0903/valet`, layout from section 8 (packages are added in the phase that needs them)
- [x] `cmd/valet` serves `GET /healthz` locally (default `127.0.0.1:8787`; 8080 clashes with a local Jenkins)
- [x] `docker-compose.yml` with DynamoDB Local; `make dev` starts both (image overridable with `DYNAMODB_IMAGE` in `.env` for networks that block Docker Hub; see `docs/development.md`)
- [x] `KeyProvider` and `SecretStore` interfaces; `LocalKeyProvider` (dev only) and in-memory store
- [x] GitHub Actions CI: build, `go test ./...`, `go vet`, `staticcheck`, `govulncheck` (`.github/workflows/go.yml`; CI uses the latest Go 1.27 patch so govulncheck sees stdlib fixes. The Go module proxy is blocked on the dev laptop, so staticcheck and govulncheck only run in CI)
- **Done when:** `make dev` runs, `/healthz` returns 200, CI is green.

### Phase 1: Vault
Concept: envelope encryption.
- [x] `vault.Seal` / `vault.Open` per S2 and S3 (`internal/vault/seal.go`; names must match `^[A-Z][A-Z0-9_]{0,63}$`)

Issue 1a, storage:
- [x] DynamoDB `SecretStore`; `KMSKeyProvider`; CI runs the store tests against DynamoDB Local

Issue 1b, admin API and CLI:
- [x] `/cli/admin/secrets` handlers (section 6.2), including P8
- [x] `valetctl secret set NAME` (S4), `valetctl secret list` (names + fingerprints only), `valetctl secret policy`, `valetctl secret delete`
- [x] Rotation keeps `previous_version` for 24 h
- [x] Tests: round trip; tampered ciphertext fails; ciphertext moved to another name fails; no path returns the value (S1)
- **Done when:** a secret can be stored and listed, and nothing can read it back.

### Phase 2: Placeholders, policy, proxy
Concept: strict parsing and deny-by-default policy.

Issue 2a, rules:
- [x] `placeholder` package with fuzz test (`go test -fuzz`)
- [x] `policy` package: P1 to P7, route matcher with `*` segments
- [x] Table tests for every P rule

Issue 2b, proxy:
- [x] `POST /v1/proxy` with a temporary dev-only static client (removed in phase 5)
- [x] Response redaction R1, R2, R3
- [x] Integration test against an `httptest` TLS upstream
- **Done when:** a header placeholder reaches a fake GitHub; a body placeholder, wrong host or wrong route gets rejected with the right code.

### Phase 3: SSRF guard
Concept: safe outbound requests.
- [x] `ssrf` package: resolver + IP checks (F2), dial checked IP (F3), F1, F4, F5
- [x] Tests: each blocked range; IPv4-mapped IPv6; DNS rebinding with a fake resolver returning public then private IP; redirect to `169.254.169.254` not followed; timeout behaviour
- **Done when:** all F rules have passing tests and the proxy uses only the safe transport.

### Phase 4: Local helper
Concept: TLS interception done safely, on the caller's own machine.
- [x] `GET /v1/catalog` (using the dev client until phase 5)
- [x] `internal/runner` and `valetctl run` per section 6.3
- [x] Tests for E1 to E6, and an end-to-end test that runs real `curl` through the helper to a fake upstream
- [x] README: how to use it and the known limits; `docs/architecture/backend.md` shows the helper
- [ ] Owner check on macOS: `curl`, `gh` and Claude Code each make one real call
- **Done when:** `valetctl run -- curl` with `Authorization: Bearer $GITHUB_TOKEN` gets a real answer, and `valetctl run -- env` shows only placeholders.

### Phase 5: Client identity and DPoP
Concept: scoped, short-lived, revocable tokens with proof of possession.

Issue 5a, identity and tokens:
- [x] `valetctl client create NAME --secrets A,B [--routes ...]`: generates an Ed25519 key pair **locally**, saves the private key to `~/.config/valet/<name>.key` (0600), registers only the public JWK
- [x] `POST /v1/token` with private_key_jwt assertion (A6) and the sealed signing key
- [x] Access token verification A1, A2, A3
- [x] `GET /v1/catalog` filtered to the client's scope
- [x] `valetctl client revoke NAME` (status + token_version bump)

Issue 5b, DPoP:
- [x] DPoP proof creation in `sdk/go`; verification A4 in Valet (including `ath`)
- [x] Replay cache with conditional put + TTL
- [x] `valetctl run` uses `sdk/go`; remove the phase 2 dev client
- [x] Tests: stolen token without key -> 401; reused proof -> 401; proof for another URL or method -> 401; old `iat` -> 401
- **Done when:** `valetctl run` works with DPoP only, every DPoP test passes, and a revoked client's live token fails on the next request.

### Phase 6: Audit and rate limits
Concept: observability.
- [x] Audit writer L1; `valetctl audit tail`; audit list and summary handlers (section 6.2)
- [x] Rate limit A5
- [x] Structured slog fields: `request_id`, `client_id`, `decision`, `latency_ms`
- **Done when:** every allowed and denied request appears in audit, and a burst gets 429s.

### Phase 7: Infra (first real deploy)
Concept: infrastructure as code.
- [x] Terraform: KMS key (key policy: Lambda role gets `kms:Decrypt` and `kms:GenerateDataKey` with encryption context condition `app=valet`), DynamoDB tables with TTL, Lambda arm64, API Gateway HTTP API with custom domain + ACM cert, IAM auth on `/cli/admin/*`, default `execute-api` endpoint disabled, CloudWatch log retention 30 days, alarms (5xx rate, 429 spikes, denied spikes), AWS Budget alert at $15/month
- [x] `make build-lambda` produces `bootstrap` for `provided.al2023` arm64
- [ ] **Human approval required before `terraform apply`.**
- **Done when:** `valetctl`, including `valetctl run`, works against `api.<domain>` end to end.

### Phase 8: Dashboard
Concept: SPA security.

Issue 8a, login:
- [x] GitHub OAuth login with server-side code exchange; owner-only (D5)
- [x] Session cookie D1, CSRF D2, no GET mutations D3

Issue 8b, passkeys and going live:
- [x] Passkey registration + step-up D4
- [x] Screens: secrets (add, rotate, delete, edit policy, never show values), clients (create, scope, one-click revoke), audit log, approvals
- [x] CSP meta and safe rendering D6
- [ ] Deploy to `app.<domain>` on GitHub Pages (prepared: the owner follows "Put the dashboard online" in `infra/README.md`)
- **Done when:** every admin action works from the browser and passkey-gated actions fail without a fresh assertion.

UI-first progress (the screens were built early, against a mock API, so the backend can be shaped by a real UI):
- [x] `web/` scaffold: Vite + React + TS, CSS modules, light and dark theme, hash router
- [x] Screens: login, secrets (create, rotate, policy, delete; values never shown), clients (register public JWK, scope, one-click revoke), approvals, audit log
- [x] Typed `AdminApi` interface matching section 6.2, with an in-memory mock adapter (`VITE_USE_MOCK=true`) and an HTTP adapter (`api/http.ts`)
- [x] Build-time CSP `<meta>` (no inline scripts), verified in a real browser with no violations
- [x] GitHub Pages workflow `.github/workflows/web.yml`
- [x] Real GitHub OAuth, session cookie + CSRF, real WebAuthn
- [x] Contract check: `web/contract.json` records every call of the HTTP adapter, and `internal/server/contract_test.go` makes them on the Go API

### Phase 9: Human approval
Concept: async approval flow.
- [x] `approval_routes` in secret policy; `202` flow; `Valet-Approval` replay header (H1, H2)
- [x] Notification to the owner (ntfy, see Q4)
- [x] `sdk/go` and `valetctl run` wait for approval and resend
- **Done when:** a risky call pauses, gets approved with a passkey, then succeeds exactly once.

### Phase 10: Ship it
- [x] `docs/openapi.yaml` complete; `docs/threat-model.md` covering section 10
- [x] README: what Valet is, the valet-key analogy, quick start with `valetctl run`, architecture diagram, security model and limits
- [ ] Tag `v0.1.0` (prepared: the owner pushes the tag, `.github/workflows/release.yml` builds the release)

---

## 10. Threat model summary

| Threat | Mitigation |
|---|---|
| Agent tries to read a key | Values never leave Valet (S1); placeholders only |
| Agent sends key to attacker host | Host lock P4; SSRF guard F1 to F5 |
| Agent writes placeholder into a body to publish the key | Headers-only default P2 |
| Agent calls "create new API key" endpoint | Route allowlist P5 (only if the owner lists routes; an empty list allows all, so use `approval_routes` H1 for dangerous endpoints) |
| Upstream returns credentials in response | Redaction R1, R2 |
| Stolen client access token | DPoP A4; 10 min expiry; revocation A3 |
| Stolen client config file | Contains only the private key path; key file is 0600; revoke the client |
| Agent misuses the helper while it runs | DPoP does **not** stop this. Scope, routes, rate limits, approvals and audit do |
| Agent reads the client key file | **Accepted in v1.** It runs as the same OS user, so 0600 does not stop it. The key gives no more than the client's scope; revoke the client. See Q6 |
| Another local process uses the helper | Per-run proxy password E1. Processes of the same OS user are not fully isolated |
| Leaked interception CA | In memory, per run, limited to catalog hosts E2 |
| Forged token for another client | Signature + pinned alg A1; identity from `sub` only A2 |
| SSRF to cloud metadata or internal network | F2, F3; Lambda has no IMDS; role has minimal permissions |
| CSRF on dashboard | SameSite=Strict, CSRF token, Origin check, passkey for critical actions |
| XSS on dashboard | CSP, text-only rendering, HttpOnly cookie, passkey still required to create access |
| Database leak | Only ciphertext + KMS-encrypted data keys; useless without KMS |
| Compromised admin AWS creds | MFA on the AWS profile; CloudTrail; KMS key can be disabled as a kill switch |
| Runaway costs | AWS Budget alert; rate limits |

---

## 11. Later (v2 ideas, do not build in v1)

- Proxy core rewritten in Rust (type-state for checked requests, `zeroize`), mirroring the Corral Electron-to-Tauri rewrite
- Adapters as separate clients: ChatGPT Action (needs a non-DPoP mode with tight scope, so design carefully), Sangam / MCP adapter
- Dynamic upstream credentials (AWS STS, short-lived GitHub App tokens)
- Hardware-bound client keys (the macOS Secure Enclave only supports P-256, so this needs ES256 next to EdDSA)
- Streaming and large responses
- Secrets imported from 1Password or Infisical
- Multi-user with per-user vaults

Reference projects worth reading for ideas (do not copy code): OneCLI (Apache 2.0), Infisical Agent Vault (MIT), Janee.

---

## 12. Monorepo and deployment

One repo, three independently deployable parts. Each has its own workflow, filtered by path, so a dashboard change never redeploys the Lambda and the other way round.

| Part | Path | Deploys to | Trigger |
|---|---|---|---|
| Dashboard | `web/` | GitHub Pages at `app.<domain>` | push to `master` touching `web/**` (`.github/workflows/web.yml`) |
| API | `cmd/`, `internal/`, `sdk/` | Lambda (arm64) behind API Gateway at `api.<domain>` | later: `api.yml`, manual approval |
| Infra | `infra/` | AWS via Terraform | manual only, human approval (rule 4) |

**Compute: Lambda, not EC2.** The plan's constraints all point the same way: about $1 to $3 a month with no idle cost, no server to patch, the SSRF guard benefits from Lambda having no instance metadata service (section 10), and the same `http.Handler` runs locally. EC2 would add patching, a public IP and an idle bill for no gain at one-owner scale. Revisit only if the 25 s or 5 MB limits (section 6.1) become a real problem.

**Dashboard hosting details**
- `vite.config.ts` uses `base: "./"`, so the same build works on `app.<domain>` and on a `github.io/<repo>` project path. Routing is hash-based because GitHub Pages cannot rewrite unknown paths to `index.html`.
- The bundle contains no secrets. The only build-time settings are `VITE_API_URL` and `VITE_USE_MOCK`, set as GitHub repository variables (not secrets). `VITE_API_URL` is also written into the CSP `connect-src`.
- Custom domain: set it in the Pages settings, then point the DNS CNAME to `<user>.github.io` and enable "Enforce HTTPS". A `CNAME` file has no effect here, because GitHub ignores it when a workflow deploys the site.
- GitHub Pages cannot send response headers. The CSP `<meta>` cannot carry `frame-ancestors`, so clickjacking protection relies on the passkey step-up (D4) and `SameSite=Strict` (D1). If real headers are wanted, move to S3 + CloudFront (Q5).
- Cross-origin setup: the SPA (`app.<domain>`) calls the API (`api.<domain>`) with `credentials: "include"`. The API must therefore return `Access-Control-Allow-Origin: https://app.<domain>` (exact origin, never `*`), `Access-Control-Allow-Credentials: true`, and allow the `X-CSRF-Token` and `Content-Type` headers. Cookies are same-site because both hosts share the registrable domain.

---

## 13. Open questions (ask the human)

- Q1. Which domain? (`<domain>` above) It is a Terraform variable with no default, so nothing else waits for the answer.
- Q2. GitHub OAuth app for dashboard login: owner creates it in phase 8; client secret stored where? (Proposal: SSM Parameter Store SecureString.)
- Q3. Should any secret ever allow `body` or `query` placeholders in v1, or keep headers-only everywhere?
- Q4. Approval notifications: answered, ntfy. The address of the topic is kept in Parameter Store.
- Q5. Dashboard on GitHub Pages (meta CSP only) or S3 + CloudFront (real security headers, under $1/month)?
- Q6. Client private key storage: a 0600 file (v1 default), or the macOS Keychain so other programs need permission to read it?
