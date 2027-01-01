# Work on Valet

Valet runs on your machine as a plain Go HTTP server. DynamoDB Local runs in Docker
next to it. Nothing talks to real AWS.

## Prerequisites

- Go (the version in `go.mod`)
- Docker with Docker Compose v2 (`docker compose`)
- Node.js and npm, only for the dashboard in `web/`

## Choose your network flow

Valet needs three things from the internet: a Docker image, Go modules and npm
packages. Pick the flow that matches your network.

| | Public internet | Private registry (Artifactory or similar) |
|---|---|---|
| Docker image | Docker Hub, nothing to set | `DYNAMODB_IMAGE` in `.env` |
| Go modules | `proxy.golang.org`, nothing to set | `GOPROXY` in your Go env |
| npm packages | `registry.npmjs.org`, nothing to set | `registry` in your user `~/.npmrc` |

### Public internet

Nothing to configure. Skip to [Run it](#run-it).

### Private registry (Artifactory or similar)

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

## Run it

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
# {"TableNames": ["valet_admin", "valet_approvals", ...]}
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

## Tests and checks

```sh
make test      # all tests with the race detector (DynamoDB tests are skipped)
make test-db   # the same, plus the DynamoDB tests (needs Docker)
make check     # build, test, lint and vuln
make test-browser   # the dashboard in a real Chrome (set CHROMEWEBDRIVER to chromedriver's directory)
make help      # list every target
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `403 Forbidden` pulling `amazon/dynamodb-local` | Docker Hub is blocked. Follow the private registry flow, step 1. |
| `not found` pulling from your mirror | That mirror does not proxy Docker Hub. Try another of your network's Docker registries. |
| `403` from `proxy.golang.org` | Set `GOPROXY`, private registry flow step 2. |
| `make run` fails with `address already in use` | Valet is already running on `8787`. Stop the other copy, or pick another loopback port: `make run VALET_ADDR=127.0.0.1:8788`. |
| `VALET_ENV is required` | You ran the binary directly. Use `make run`, which sets the dev variables. |

## Settings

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
