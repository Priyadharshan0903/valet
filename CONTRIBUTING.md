# Contributing to valet

Thanks for helping with valet. Small, focused changes are easiest to review.

## Before you start

- Check the open issues first. If you want to work on one, leave a comment on it so two people do not do the same work.
- For a security problem, do not open a public issue. Follow [SECURITY.md](SECURITY.md) instead.
- Never commit a real API key, token or other secret. Use the example values from `.env.example` in tests and docs.

## Set up

You need Go and, for the full stack, Docker.

```sh
git clone https://github.com/Priyadharshan0903/valet.git
cd valet
make build
```

## Run the checks

Run these before opening a pull request:

```sh
make fmt
make vet
make test
```

For the parts that need the database and other services, bring the stack up first:

```sh
make up
make migrate
make seed
make smoke
```

If a check fails on your change, say so in the pull request and paste the failing output.

## Pull requests

- Keep one change per pull request and link the issue it fixes.
- Explain what changed and how you tested it.
- Add or update a test for behavior changes. Documentation-only changes do not need a new test, but say that in the pull request.
- If AI tools helped write the change, note that in the pull request.
