# Security

Valet keeps API keys away from the programs that use them, so a hole in it matters.
Please tell me about one in private first.

## Report a problem

Open the [Security tab](https://github.com/Priyadharshan0903/valet/security) of this
repository and choose "Report a vulnerability". Only the maintainer can read it.
Please do not open a public issue or pull request for it.

It helps to say:

- what someone could do with it, and what they need to have first
- the steps or a small test that shows it, with made-up keys only
- the version (`valetctl version`) or the commit

This is a project by one person. You will get an answer as soon as possible, and
credit in the advisory if you want it.

## What counts

Anything that breaks a rule in [`docs/invariants.md`](docs/invariants.md), such as a
way to read a secret value, send a key to another host, act as another client, reach
an internal address or skip an approval.

[`docs/threat-model.md`](docs/threat-model.md) says what Valet does not try to stop. A
report about one of those is still welcome if it shows that things are worse than
described there.

## Versions

Only the latest release and `master` get fixes.
