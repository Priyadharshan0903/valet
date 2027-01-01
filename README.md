# Valet

A self-hosted credential broker. Agents and apps send requests with
placeholders like `{{secret:GITHUB_TOKEN}}`. Valet checks who is asking and
what they want to do, swaps in the real key, forwards the request, and scrubs
the response. The caller never sees the real key.

The design and the build plan live in [`PLAN.md`](PLAN.md). The dashboard has
its own notes in [`web/README.md`](web/README.md).

## Architecture

```mermaid
flowchart LR
  subgraph callers["Callers"]
    tool["Any command<br/>curl, Claude Code"]
    helper["Local helper<br/>valetctl run"]
    agent["Your Go code<br/>Go SDK"]
    cli["Owner<br/>valetctl"]
    spa["Dashboard<br/>app.domain, GitHub Pages"]
  end

  github["GitHub OAuth<br/>dashboard login"]

  subgraph aws["AWS ap-south-1"]
    apigw["API Gateway<br/>api.domain"]
    lambda["Valet<br/>Go Lambda"]
    ddb[("DynamoDB<br/>secrets, clients,<br/>approvals, audit")]
    kms["KMS<br/>envelope key"]
    logs["CloudWatch<br/>logs, alarms"]
  end

  dest["Destination APIs<br/>GitHub, Stripe, ..."]

  tool -- "placeholder" --> helper
  tool -. "other hosts: plain tunnel" .-> other["Any other host"]
  helper -- "/v1 token and proxy<br/>DPoP-bound JWT" --> apigw
  agent -- "/v1 token and proxy<br/>DPoP-bound JWT" --> apigw
  cli -- "/cli/admin<br/>IAM SigV4" --> apigw
  spa -- "/admin<br/>cookie, CSRF, passkey" --> apigw
  spa -. login .-> github
  apigw --> lambda
  lambda --> ddb
  lambda --> kms
  lambda --> logs
  lambda -- "real key injected" --> dest
```

A caller sends a request with placeholders to `/v1/proxy`. Valet checks the
caller's identity and the secret's policy, decrypts the real key with KMS,
forwards the request and scrubs the response. The real key never leaves AWS.

Inside the Valet service: [`docs/architecture/backend.md`](docs/architecture/backend.md).
DynamoDB tables: [`docs/architecture/data-model.md`](docs/architecture/data-model.md).

## Local setup

Valet runs on your machine as a plain Go HTTP server. DynamoDB Local runs in
Docker next to it. Nothing talks to real AWS.

### Prerequisites

- Go (the version in `go.mod`)
- Docker with Docker Compose v2 (`docker compose`)
- Node.js and npm, only for the dashboard in `web/`

### Choose your network flow

Valet needs three things from the internet: a Docker image, Go modules and npm
packages. Pick the flow that matches your network.

| | Public internet | Private registry (Artifactory or similar) |
|---|---|---|
| Docker image | Docker Hub, nothing to set | `DYNAMODB_IMAGE` in `.env` |
| Go modules | `proxy.golang.org`, nothing to set | `GOPROXY` in your Go env |
| npm packages | `registry.npmjs.org`, nothing to set | `registry` in your user `~/.npmrc` |

#### Public internet

Nothing to configure. Skip to [Run it](#run-it).

#### Private registry (Artifactory or similar)

Use this when Docker Hub, `proxy.golang.org` or `registry.npmjs.org` are
blocked (they usually answer `403 Forbidden`) and your network offers a
mirror instead.

**Keep mirror URLs out of the repo.** Every setting below lives in a
git-ignored file or in your own user config, so commits stay the same for
everyone and CI keeps using the public registries.

1. **Docker image.** Log in to your Docker mirror, then point Compose at it:

   ```sh
   docker login <docker-mirror-host>
   cp .env.example .env
   ```

   Edit `.env` and set the image to the mirror's copy:

   ```sh
   DYNAMODB_IMAGE=<docker-mirror-host>/amazon/dynamodb-local:latest
   ```

   Compose reads `.env` on its own, so `make dev` and `make db-up` pick it up.
   Check that the image pulls with `docker compose pull dynamodb`.

2. **Go modules.** Set the proxy in your Go env (stored in your home
   directory, not the repo):

   ```sh
   go env -w GOPROXY=https://<go-mirror-url>,direct
   ```

   This also covers `make lint` and `make vuln`, which download pinned tools.
   Never add a `GOPROXY` line to files in this repo.

3. **npm packages.** Set the registry in your user `~/.npmrc`, never in
   `web/.npmrc`:

   ```sh
   npm config set registry https://<npm-mirror-url>/
   ```

   `web/.npmrc` already keeps registry URLs out of `package-lock.json`, so a
   lockfile made against a mirror still works in CI.

### Run it

```sh
make dev
```

This starts DynamoDB Local on `127.0.0.1:8000`, then runs Valet on
`127.0.0.1:8787` with dev settings (`VALET_ENV=dev`, `VALET_LOCAL=1`, and
the dev-only local key provider). Stop Valet with `Ctrl+C`.

Check that both are up:

```sh
curl http://127.0.0.1:8787/healthz
# {"status":"ok"}

AWS_ACCESS_KEY_ID=local AWS_SECRET_ACCESS_KEY=local AWS_REGION=ap-south-1 \
  aws dynamodb list-tables --endpoint-url http://localhost:8000
# {"TableNames": []}
```

Any access key and region work against DynamoDB Local. Its data lives in
memory, so `make db-down` wipes it.

By default each run of Valet makes a new local master key, so nothing stored by
an earlier run could be decrypted. That is why `make dev` starts with an empty
database. To keep your data across restarts, set your own key first:

```sh
export VALET_LOCAL_MASTER_KEY=$(openssl rand -base64 32)
```

To run the pieces on their own:

```sh
make db-up     # DynamoDB Local only
make run       # Valet only, with secrets in memory (no Docker)
make db-down   # stop DynamoDB Local
```

### Store a secret

With `make dev` running in another terminal:

```sh
go install ./cmd/valetctl

valetctl secret set GITHUB_TOKEN --host api.github.com   # asks for the value, hidden
valetctl secret list                                     # never shows a value
valetctl secret policy GITHUB_TOKEN --route "GET /user"  # limit it to one route
valetctl secret set GITHUB_TOKEN                         # rotate it, same policy
valetctl secret delete GITHUB_TOKEN
```

A script can pipe the value in instead. The value is never accepted as an
argument, because it would stay in your shell history. `VALET_URL` points
`valetctl` at another address, which must be `https` unless it is loopback.

### Register a client

A client is one caller, such as Claude Code on your laptop. It has its own key
and may use only the secrets you name:

```sh
valetctl client create laptop --secrets GITHUB_TOKEN --routes "GET /user"
valetctl client list
valetctl client revoke laptop     # cuts it off at once
```

The key pair is made on your machine. The private key stays in
`~/.config/valet/laptop.key`, and only the public key is sent to Valet.

### Run a command through Valet

`valetctl run` starts any command so that its API calls go through Valet. The
command needs no changes, and it never holds the real key.

```sh
valetctl run -- sh -c 'curl https://api.github.com/user -H "Authorization: Bearer $GITHUB_TOKEN"'
valetctl run -- claude
valetctl run -- env | grep GITHUB_TOKEN     # GITHUB_TOKEN={{secret:GITHUB_TOKEN}}
```

It runs as the only client in `~/.config/valet`. With several, pick one:
`valetctl run --client laptop -- claude`.

The command gets one variable per secret, and each holds only a placeholder. A
local helper on `127.0.0.1` catches requests to the hosts of your secrets and
sends those with a placeholder to Valet, which puts the real key in. Requests to
any other host go through a plain tunnel that the helper cannot read.

An error from Valet reaches the command as a normal HTTP error with a
`Valet-Error` header, for example `403` and `Valet-Error: route_not_allowed`.

**Known limits**

- Tools that ignore `HTTPS_PROXY` or the certificate variables do not work. Go
  programs on macOS, such as `gh`, may use the system keychain instead of
  `SSL_CERT_FILE`.
- A tool that encodes the key or signs with it cannot use a placeholder. That
  covers AWS SigV4, and `git push` over HTTPS, which puts the token in
  `Authorization: Basic`.
- No WebSockets, no streaming answers and no large transfers on the hosts of
  your secrets: 1 MB per request and 4 MB per answer.
- `valetctl run` stops if `HTTPS_PROXY` is already set, because it cannot chain
  proxies.

**What a thief could do**

Every call to Valet carries a short-lived token and a DPoP proof, signed with the
client's private key for that one request. A stolen token is useless without the
key, and a stolen proof cannot be used twice.

DPoP does not stop an agent from misusing `valetctl run` while it is running. The
helper signs whatever the agent sends. The secret's policy and the client's scope
limit the damage, so give each client only the secrets and routes it needs. The
rate limit stops a flood, risky routes can wait for your approval, and the audit
log shows what was done.

### Approve risky calls yourself

Mark the routes that need you. This one lets an agent read everything, but asks
you before it deletes a repository:

```sh
valetctl secret policy GITHUB_TOKEN --approval-route "DELETE /repos/*/*"
```

The call then waits. With `valetctl run`, the tool just sees a slow request, for up
to 5 minutes. You open Approvals in the dashboard, look at the method, address,
headers and start of the body, and approve it with your passkey or deny it. An
approval covers that one exact request, works once and lasts 15 minutes. A client
can have 5 requests waiting.

Approvals need the dashboard. Without it, these routes are closed. `valetctl` cannot
approve anything, because an agent on your machine could run it.

To get a push message when something waits, install [ntfy](https://ntfy.sh) on your
phone, subscribe to a long random topic and set `VALET_NTFY_URL` to
`https://ntfy.sh/<topic>`. The message has the client, the method, the host and a
link to the dashboard. Anyone who knows the topic can read it, so keep it to
yourself.

### See what happened

Every request through Valet leaves one entry, allowed or not:

```sh
valetctl audit tail
valetctl audit tail --client laptop --follow
```

An entry has the time, the client, the method, host and path, the secret names,
the decision and the destination's status. It never has a secret value, a query
string or a body. Entries are kept for 90 days.

A client over its limit (`--rate-limit`, 60 requests per minute unless you change
it) gets `429` with a `Retry-After` header.

### Use Valet from Go

```go
key, err := valet.LoadKey(home + "/.config/valet/laptop.key")
client, err := valet.New("http://127.0.0.1:8787", key)
resp, err := client.Proxy(ctx, valet.ProxyRequest{
	Method:  "GET",
	URL:     "https://api.github.com/user",
	Headers: map[string]string{"Authorization": "Bearer {{secret:GITHUB_TOKEN}}"},
})
```

The package is `github.com/Priyadharshan0903/valet/sdk/go`. It gets tokens and
signs a new proof for every request.

### Dashboard

```sh
cd web
npm install
npm run dev    # http://localhost:5173, mock API by default
```

To sign in with GitHub and see a real Valet, follow
[`web/README.md`](web/README.md).

You can look at everything and revoke a client with just your login. Every other
change needs a passkey check from the last 5 minutes. For your first passkey, get
a code and paste it when the dashboard asks for it:

```sh
valetctl admin passkey-enroll   # works once, for 10 minutes
```

Add a second passkey from the menu under your name. If you lose them all,
`valetctl admin passkey-reset` removes them so that you can start again.

### Tests and checks

```sh
make test      # all tests with the race detector (DynamoDB tests are skipped)
make test-db   # the same, plus the DynamoDB tests (needs Docker)
make check     # build, test, lint and vuln
make test-browser   # the dashboard in a real Chrome (set CHROMEWEBDRIVER to chromedriver's directory)
make help      # list every target
```

### Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `403 Forbidden` pulling `amazon/dynamodb-local` | Docker Hub is blocked. Follow the private registry flow, step 1. |
| `not found` pulling from your mirror | That mirror does not proxy Docker Hub. Try another of your network's Docker registries. |
| `403` from `proxy.golang.org` | Set `GOPROXY`, private registry flow step 2. |
| `make run` fails with `address already in use` | Valet is already running on `8787`. Stop the other copy, or pick another loopback port: `make run VALET_ADDR=127.0.0.1:8788`. |
| `VALET_ENV is required` | You ran the binary directly. Use `make run`, which sets the dev variables. |

### Settings

Valet reads its settings from environment variables and refuses to start when
one is missing or unsafe.

| Variable | Values | Notes |
|---|---|---|
| `VALET_ENV` | `dev`, `prod` | Required |
| `VALET_LOCAL` | `1`, `0` | `1` runs a plain HTTP server |
| `VALET_ADDR` | `127.0.0.1:8787` | Loopback only |
| `VALET_PUBLIC_URL` | `https://api.example.com` | The address clients use. Tokens are bound to it. Required in prod |
| `VALET_STORE` | `memory`, `dynamodb` | Defaults to `memory` in dev and `dynamodb` in prod. `memory` is refused in prod |
| `VALET_DYNAMODB_ENDPOINT` | `http://127.0.0.1:8000` | Dev only and loopback only. Required in dev with `dynamodb`, so dev never touches real AWS |
| `VALET_KEY_PROVIDER` | `local`, `kms` | Defaults to `kms`. `local` is refused in prod |
| `VALET_KMS_KEY_ID` | key ID, ARN or alias | Required with `kms` |
| `VALET_DASHBOARD_URL` | `https://app.example.com` | Turns on the dashboard's API. Must share the domain of `VALET_PUBLIC_URL`. In dev, `http://localhost:5173` |
| `VALET_GITHUB_CLIENT_ID` | from your OAuth app | Required with the dashboard |
| `VALET_GITHUB_OWNER_ID` | your numeric GitHub ID | Only this account can sign in |
| `VALET_GITHUB_CLIENT_SECRET_PARAM` | `/valet/github-client-secret` | Name of the SSM parameter that holds the client secret |
| `VALET_GITHUB_CLIENT_SECRET` | the secret itself | Dev only, instead of the parameter |
| `VALET_NTFY_URL_PARAM` | `/valet/ntfy-url` | Optional. Name of the SSM parameter that holds the address for approval alerts |
| `VALET_NTFY_URL` | `https://ntfy.sh/<topic>` | Dev only, instead of the parameter |
| `VALET_LOCAL_MASTER_KEY` | 32 bytes, base64 | Optional, `local` only |

## Deploy to AWS

Follow [`infra/README.md`](infra/README.md). Then set `VALET_URL` to
`https://api.<your domain>`, and `valetctl` signs its calls with your AWS profile.

## License

Apache License 2.0. See [LICENSE](LICENSE).
