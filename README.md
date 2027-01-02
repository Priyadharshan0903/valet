# Valet

Let agents and scripts use your API keys without ever giving them the keys.

When you hand your car to a valet, you give them the valet key. It starts the car,
but it does not open the glove box, and you can take it back. Valet does the same
for API keys. An agent such as Claude Code gets a placeholder,
`{{secret:GITHUB_TOKEN}}`, and uses it like the real thing. Valet checks who is
asking and what for, swaps in the real key on the way out, and scrubs it from the
answer.

- **The key stays in Valet.** It is encrypted with KMS, and no API, command or screen
  ever shows it again.
- **It works with tools as they are.** `valetctl run -- <command>` needs no changes to
  the command.
- **You set the limits**: which hosts and routes, how often, and which calls wait until
  you approve them with a passkey.
- **You see everything** in an audit log, and one click cuts a client off.

Valet is a single Go service for one owner. It runs on your machine, or in your own
AWS account for about $1 to $3 a month.

If Valet is useful to you, a star helps others find it.

## Quick start

You need Go (the version in `go.mod`), `curl` and a GitHub token, best one with few
rights. This keeps everything in memory on your own machine.

```sh
git clone https://github.com/Priyadharshan0903/valet
cd valet
make run        # Valet on 127.0.0.1:8787, leave it running
```

In a second terminal, in the same directory:

```sh
go install ./cmd/valetctl
export PATH="$PATH:$(go env GOPATH)/bin"

# 1. Store the key. It asks for the value and does not show it.
valetctl secret set GITHUB_TOKEN --host api.github.com --route "GET /user"

# 2. Make a client. An agent can use only what its client may use.
valetctl client create laptop --secrets GITHUB_TOKEN

# 3. The command sees a placeholder.
valetctl run -- sh -c 'echo $GITHUB_TOKEN'
# {{secret:GITHUB_TOKEN}}

# 4. But its calls work.
valetctl run -- sh -c 'curl -s https://api.github.com/user -H "Authorization: Bearer $GITHUB_TOKEN"'

# 5. Anything else is refused, and all of it is in the log.
valetctl run -- sh -c 'curl -s https://api.github.com/user/repos -H "Authorization: Bearer $GITHUB_TOKEN"'
valetctl audit tail
```

Now start your agent with `valetctl run -- claude`, or any other command.

When you stop `make run`, everything in it is gone. The client's key file stays, so
before you create `laptop` again, delete `~/.config/valet/laptop.key`. To keep your
data between runs, see [`docs/development.md`](docs/development.md).

## How it works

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

`valetctl run` starts a small proxy on your machine and points the command at it.
Requests with a placeholder go to Valet. Valet checks the client and the policy,
decrypts the real key with KMS, sends the request on and scrubs the answer. Every other
request goes straight to where it was going. If its host is in none of your policies,
it stays encrypted and the helper cannot read it.

| Read more | |
|---|---|
| [`docs/architecture/backend.md`](docs/architecture/backend.md) | The parts of the service, and what happens to a request |
| [`docs/architecture/data-model.md`](docs/architecture/data-model.md) | The DynamoDB tables |
| [`docs/openapi.yaml`](docs/openapi.yaml) | The API |
| [`PLAN.md`](PLAN.md) | The design and the decisions behind it |

## How is this different from OneCLI?

[OneCLI](https://github.com/onecli/onecli) solves the same problem: the agent uses a
key without holding it. Valet is built for the day something goes wrong: a token gets
copied, an API sends the key back, or an agent is tricked into a risky call.

| | Valet | OneCLI |
|---|---|---|
| **If someone copies the agent's token** | It is useless without the client's private key, because every call needs a new DPoP proof | It works until the session ends or you end it |
| **If an API sends the key back** | The answer is scrubbed, and refused if Valet cannot scan it | OneCLI does not promise to remove every copy |
| **Approving a risky call** | In the dashboard, with a passkey check from the last 5 minutes | In the dashboard, or through its API with a key that may approve |
| **Limits** | Hosts and routes per secret, and again per client | Permissions per service, the same for every session that has it |
| **Runs on** | One Go service, on your machine or as a Lambda in your own AWS account | Docker with PostgreSQL, Kubernetes, or OneCLI Cloud |
| **Apps** | Any API that takes a key as plain text in the request | About 75 connected apps, many with OAuth sign-in, and Postgres |
| **Made for** | One owner today | One person self-hosted, or a team on OneCLI Cloud |

**Pick Valet** if you want your keys in your own account, a stolen token to be worth
nothing, and the risky calls you choose to wait for your passkey.

**Valet is still in progress, and this is only the start.** The first release comes
next. Ideas for after that are short-lived AWS and GitHub tokens, streaming, secrets
from 1Password or Infisical, and several users with their own vaults. The list is in
[`PLAN.md`](PLAN.md). If you need OAuth apps or a team today, OneCLI has them.

The OneCLI column is from its README, docs and
[trust model](https://onecli.sh/docs/guides/trust-model) in January 2027. If something
has changed, please open an issue.

## Security

What Valet promises:

- A client never gets a real key, and neither does anyone who asks the API.
- A key goes only to the hosts you listed, only on the routes you allowed, and never
  to an internal address.
- A stolen access token is useless without the client's private key.
- Revoking a client works on its very next request.
- A call that needs your approval runs once, and only exactly as you saw it.

What it does not promise:

- **An agent can still misuse what you allow.** If it may delete repositories, it can
  be tricked into deleting them. Allow little, and put approvals on what you would
  regret.
- **An agent that runs as your user can read what your user can read**, such as the
  client's key file or an AWS profile that is signed in. It gets no real key that way,
  but it can act as that client until you revoke it, or change policies with your
  profile.
- **Valet trusts the destination.** An allowed API that shows your key to others is
  beyond its reach.

[`docs/threat-model.md`](docs/threat-model.md) has the whole picture, and
[`docs/invariants.md`](docs/invariants.md) lists every rule with the tests that try to
break it. To report a problem, see [`SECURITY.md`](SECURITY.md).

## Use it

### Store a secret

```sh
valetctl secret set GITHUB_TOKEN --host api.github.com   # asks for the value, hidden
valetctl secret list                                     # never shows a value
valetctl secret policy GITHUB_TOKEN --route "GET /user"  # limit it to one route
valetctl secret set GITHUB_TOKEN                         # rotate it, same policy
valetctl secret set DEPLOY_KEY --host api.example.com < key.pem   # a value with several lines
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

When login itself fails with `invalid_client`, `valetctl` and the Go SDK add a hint
on the client side. Valet's own answer stays the same:

- If this machine's clock and Valet's `Date` header differ by more than 30 seconds,
  the hint gives the difference and asks you to check the clock and time zone.
  Valet never corrects your time.
- Otherwise, check that `VALET_URL` (or the URL passed to `valet.New`) is exactly
  Valet's public URL, and that the client was not revoked. Tokens are bound to the
  exact address: `http://localhost:8787` does not match `http://127.0.0.1:8787`.

When the server answers `invalid_dpop_proof` and this machine's clock differs from
Valet's `Date` header by more than 30 seconds, the Go SDK adds the same clock hint.
Valet's own answer stays unchanged, and a proof that is refused for another reason
gets no hint.

**Known limits**

- A real key that is still exported in your shell is not passed on, but the command
  can read it from the process that started it. `valetctl run` warns you: `unset` it
  first, and take it out of files such as `~/.zshrc`.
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

Every request that a client sends through Valet leaves one entry, allowed or not.
Callers that Valet does not know appear only in its own log:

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

With just your login you can look at everything, revoke a client and take away some
of what it may use. Every other change needs a passkey check from the last 5 minutes. For your first passkey, get
a code and paste it when the dashboard asks for it:

```sh
valetctl admin passkey-enroll   # works once, for 10 minutes
```

Add a second passkey from the menu under your name. If you lose them all,
`valetctl admin passkey-reset` removes them so that you can start again.

## Deploy to AWS

Follow [`infra/README.md`](infra/README.md). Then set `VALET_URL` to
`https://api.<your domain>`, and `valetctl` signs its calls with your AWS profile.

Every release has `valetctl` for macOS and Linux, with checksums. Or build it with
`go install github.com/Priyadharshan0903/valet/cmd/valetctl@latest`.

## Develop

[`docs/development.md`](docs/development.md) covers the local setup, the settings, the
tests and common problems. The dashboard has its own notes in
[`web/README.md`](web/README.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
