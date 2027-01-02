# Contribute to Valet

Thank you for wanting to help. Small fixes, bug reports and ideas are all welcome.

**Found a security problem?** Please do not open an issue or a pull request for it.
Follow [`SECURITY.md`](SECURITY.md) instead.

Everyone who takes part follows our [code of conduct](CODE_OF_CONDUCT.md). It also says
where to write if someone does not.

## Pick an issue

1. Look at the [good first issues](https://github.com/Priyadharshan0903/valet/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
   Each one says what the problem is and when it is done. Some also say which issue has
   to come first.
2. **Comment on the issue before you start**, and wait for an answer. Someone may
   already be working on it.
3. If the issue has the label `needs decision`, the owner decides first how it should
   work. Your opinion in a comment helps.

No issue for what you have in mind? Open one first, so that you do not write code that
does not fit. A typo or a broken link needs no issue.

## Get to a passing test

You need:

- Git, Make and Go (the version in `go.mod`)
- on Linux also `gcc`, because the tests use Go's race detector
- macOS or Linux. On Windows, use WSL, because `valetctl` does not build on Windows
  itself

Fork the repository on GitHub, then:

```sh
git clone https://github.com/<your name>/valet
cd valet
make test
```

The first run downloads the Go modules. You do not need Docker or an AWS account, and
the tests that need DynamoDB are skipped. When every line says `ok` or
`no test files`, you are ready.

[`docs/development.md`](docs/development.md) has the rest: how to run Valet, networks
that block downloads, every setting and common problems. For the dashboard, see
[`web/README.md`](web/README.md).

## Run the right checks

| You changed | Run |
|---|---|
| Go code | `make test` and `make lint` |
| Code that talks to DynamoDB | `make test-db` too (needs Docker) |
| The dashboard, in `web/` | `npm ci` and `npm run build`, both in `web/` |
| What the dashboard asks for, in `web/src/api` | `make contract`, then `go test ./internal/server` |
| Terraform, in `infra/` | `make infra-check` (needs Terraform) |
| Only `.md` files | `go test ./docs/` |

GitHub runs the checks again on your pull request.

## The main rules

Valet holds real API keys, so some rules are strict.

- **When in doubt, refuse.** If a check cannot be completed, the request is rejected. It
  is never let through.
- **No real keys, anywhere.** Not in code, tests, logs, issues or screenshots. Tests use
  values that are plainly fake, such as `ghp_TESTONLY000000000000000000000000000`. In Go
  code, a secret value stays in a `[]byte`, is cleared after use and is never logged.
- **A security rule needs a test.** [`docs/invariants.md`](docs/invariants.md) lists the
  rules and the tests that try to break them. If you add a rule, add its test in the
  same pull request.
- **Tests never touch real AWS.** Use fakes and DynamoDB Local.
- **The standard library first.** Section 5 of [`PLAN.md`](PLAN.md) lists the
  dependencies that are approved. Ask on the issue before you add another one.
- **No em dash character**, in code, documents or commit messages. Use a comma, a colon
  or a new sentence.

## Open a pull request

- One issue, one pull request. Leave other clean-ups for another one.
- Small commits with [Conventional Commits](https://www.conventionalcommits.org/)
  messages, such as `fix(cli): wait for the end of a slow paste`.
- A bug fix comes with a test that fails without it.
- If people will notice the change, update the documents in the same pull request.
- Fill in the template: what changed, why, and how you tested it. If you could not run
  a check, say so. That is fine.

**AI tools are welcome, but you must understand what you send.** Read every line first,
run the checks yourself, and be ready to explain why the change is right.

Our rules for AI tools are in [`AGENTS.md`](AGENTS.md), with the big picture of where Valet
is going. Many tools read that file by themselves. If yours does not, tell it to start
there.
