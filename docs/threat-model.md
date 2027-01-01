# Threat model

This page says what Valet protects, from whom, and where that protection ends. The
rules in brackets, such as (P4), are in [`PLAN.md`](../PLAN.md) section 7, and
[`invariants.md`](invariants.md) names the tests for each.

## What is at stake

1. **The real API keys.** Nobody but Valet and the destination should ever see one.
2. **What the keys can do.** A program that cannot read a key can still use it, so
   Valet limits where, how often and for what.
3. **The owner's control**: the policies, the list of clients and the audit log.

## Who is trusted

| Who | Trust |
|---|---|
| The owner, with their GitHub login, passkey and AWS profile | Full |
| Valet's code, the Lambda role, KMS and DynamoDB | Full |
| A client, such as an agent or a script | Only as far as its scope. Assume that it is confused, or follows instructions from a web page that it read |
| A destination, such as GitHub | It gets the key, so it must be trusted with it. Its answers are not trusted |
| Everyone else on the internet | None |

## What Valet stops

| Threat | What stops it |
|---|---|
| An agent reads a key | Values never leave Valet, and no API returns one (S1). The agent only has placeholders |
| It sends the key to its own server | The key goes only to exact hosts that the owner listed (P4), over https (F1), and redirects are not followed (F4) |
| It writes the placeholder into an issue or a message, to publish the key | Placeholders work only in headers, unless the owner opens another place (P2) |
| It calls an endpoint that makes a new key | Routes can be limited (P5) or wait for approval (H1). Known key formats are hidden in answers (R2) |
| The destination sends the key back | The answer is scanned for the key in many encodings (R1), and one that cannot be scanned is refused (R3) |
| Someone steals an access token | It is useless without the client's private key (A4), and ends after 10 minutes |
| Someone replays a request | Each proof works once (A4) |
| Someone pretends to be another client | Tokens are signed, and only the token says who is calling (A1, A2) |
| A client must go, now | Revoking takes one click and works on the very next request (A3) |
| A request to the cloud's metadata service or an internal host | Valet resolves names itself and refuses every address that is not public (F2, F3) |
| Another website uses the owner's open dashboard | A strict cookie, an exact origin and a CSRF token (D1, D2). Changes also need a passkey (D4) |
| Someone steals the dashboard session | They can look, revoke clients and deny requests. Everything else needs a passkey check in that session from the last 5 minutes, so a thief has to come right after one of yours. Adding a passkey needs such a check too, or a code from the command line for the first one |
| Script injection in the dashboard | A strict content policy, and names are always text (D6) |
| Someone copies the database | It holds ciphertext, and data keys that only KMS can open (S2, S3) |
| An agent floods the API or the owner | A limit per client (A5), at most 5 waiting requests per client, and a budget alert |

## What Valet does not stop

Read this part before you rely on Valet.

**An agent that misuses what it is allowed to do.** This is the big one. If a client
may delete repositories, an agent that was tricked by a web page can delete them, and
the request looks like any other. DPoP does not help, because the helper signs
whatever the agent sends. Give each client few secrets and few routes, let risky
routes wait for approval, and look at the audit log.

**An agent that reads the client's key file.** `~/.config/valet/<name>.key` can only
be read by your user. An agent that runs as your user can read it too, copy it, and
send its own requests until you revoke the client. It gets no real key that way, and
no more than the client's scope. A separate OS user or a container for the agent
closes this gap. `valetctl run` does not.

**An agent that acts as the owner.** An agent that runs as your user can also run
`valetctl` with your AWS profile, if that profile is signed in. It could then widen a
scope or remove an approval rule. It still cannot read a value or approve a request.
Use a separate AWS profile for Valet with a short session, and do not leave it signed
in where agents run. In local dev, `/cli/admin` has no login at all, so use only test
keys there.

**A destination that shows the key to others.** Valet scans the answer to this one
request. If an allowed host stores a header, or changes the key before it sends it
back, for example reversed or split into pieces, Valet cannot see that. Allow a key
only on the API that it belongs to.

**Methods that hide in the request.** Some servers let a parameter such as
`_method=DELETE` change what a `POST` does. Valet refuses the headers that do this
(P6), but it does not look for such parameters in the query or the body. If your API
has them, put an approval on the `POST` route.

**What you approve without reading.** The page shows the method, address, headers and
the first 2 KB of the body, and says when something is cut or hidden. It cannot tell you whether
the request is a good idea.

**A stolen AWS admin account.** Whoever controls the account can read everything that
Valet can. Use MFA, and turn off the KMS key in an emergency: without it, no value can
be opened.

**Attacks on availability.** The gateway limits the whole API, so a stranger who sends
many requests can use up that limit and block your agents for a while. They get nothing
else.

**Other gaps we know of**

- Programs that ignore the proxy or certificate settings do not go through Valet. They
  fail, because a placeholder is not a key. They do not leak anything.
- Programs of the same user can read each other's environment. So if a real key is
  still exported in your shell, a command under `valetctl run` can find it there, even
  though it only gets the placeholder. `valetctl run` warns about keys with the name
  of a secret. It cannot know about a copy under another name.
- The helper's password is in the environment of the command, so any program of the
  same user can read it and use the helper while it runs.
- Go strings and the garbage collector mean that parts of a key can stay in the
  memory of the Lambda for a while after use. Zeroing (S5) makes that shorter, not
  impossible.
- The dashboard is on GitHub Pages, which cannot send security headers, so another
  site can put it in a frame. The strict cookie means that the frame is signed out.
- `last_used_at`, names, policies and the last 4 characters of a key are not
  encrypted in the database beyond what DynamoDB does by itself.

## If something goes wrong

| What happened | Do this |
|---|---|
| An agent did something odd | Revoke its client, in the dashboard or with `valetctl client revoke NAME`. Then read `valetctl audit tail --client NAME` |
| A client key was copied | Revoke the client and create a new one. The old key can never be registered again |
| A real key leaked | Replace it at its provider first, then store the new one with `valetctl secret set NAME` |
| You lost your passkey | `valetctl admin passkey-reset`, then `valetctl admin passkey-enroll` |
| You do not trust anything any more | Disable the KMS key. Every request with a placeholder then fails |
