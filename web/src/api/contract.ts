// Writes ../../contract.json: every call the dashboard makes, as the real http.ts
// sends it, with an answer that has the declared types. A Go test
// (internal/server/contract_test.go) makes the same calls on the real API and
// compares the answers. A new method in AdminApi does not compile until it is
// here, so the two sides cannot drift apart.
//
//   npm run contract
//
// Node runs this file as it is. It must not import anything that needs Vite.

import { createHttpApi } from "./http.ts";
import type { AdminApi, Approval, AuditEntry, Client, Passkey, SecretMeta, SecretPolicy, Session } from "./types.ts";

type Method = keyof AdminApi;
interface Example<M extends Method> {
  method: M;
  args: Parameters<AdminApi[M]>;
  /** What the server answers, one for each request. "ANY" is not compared. */
  answers: unknown[];
}
const example = <M extends Method>(method: M, args: Parameters<AdminApi[M]>, answer: Awaited<ReturnType<AdminApi[M]>>, more: Partial<Example<M>> = {}): Example<M> => ({
  method, args, answers: answer === undefined ? [null] : [answer], ...more,
});

const when = "2026-01-02T03:04:05Z";
const session: Session & { csrf_token: string } = { github_login: "octocat", github_id: 1, csrf_token: "TESTONLY" };
const policy: SecretPolicy = { allowed_hosts: ["api.github.com"], allowed_routes: ["GET /user"], allowed_in: ["headers"], approval_routes: [] };
const secret: SecretMeta = { name: "GITHUB_TOKEN", fingerprint: "TEST", revision: 1, version: 1, policy, created_at: when, rotated_at: null, last_used_at: null };
const scope = { secrets: ["GITHUB_TOKEN"], routes: ["GET /user"], rate_limit_per_min: 60 };
// The key of RFC 8037, appendix A. Its thumbprint decides the client's ID.
const jwk = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" } as const;
const client: Client = {
  client_id: "cli_kPrK_qmxVWaYVA9w", name: "laptop", jkt: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", scope, status: "active",
  token_version: 1, created_at: when, last_seen_at: null,
};
const entry: AuditEntry = {
  id: "req_1", ts: when, client_id: client.client_id, client_name: "laptop", secret_names: ["GITHUB_TOKEN"], method: "GET",
  host: "api.github.com", path: "/user", decision: "allowed", upstream_status: 200, latency_ms: 12, source_ip: "192.0.2.1",
};
// The Go test puts the ID of a waiting request in the place of "APPROVAL".
const approval: Approval = {
  approval_id: "APPROVAL", client_id: client.client_id, client_name: "laptop", secret_names: ["GITHUB_TOKEN"], method: "DELETE",
  host: "api.github.com", path: "/repos/me/app", query: "", headers: "", headers_cut: false, body: "", body_size: 0, body_cut: false, status: "pending",
  created_at: when, expires_at: when,
};
const added: Omit<Passkey, "last_used_at"> = { id: "AAAA", name: "Laptop", created_at: when };

// login() is not here, because it leaves the page. The order is one in which each
// call works after the ones before it.
const examples = {
  getSession: example("getSession", [], session),
  addPasskey: example("addPasskey", ["Laptop", "CODE"], { ...added, last_used_at: null }, { answers: ["ANY", added] }),
  checkPasskey: example("checkPasskey", [], undefined, { answers: ["ANY", null] }),
  listPasskeys: example("listPasskeys", [], [{ ...added, last_used_at: when }]),
  putSecret: example("putSecret", [{ name: secret.name, value: "ghp_TESTONLY", policy }], secret),
  rotateSecret: example("rotateSecret", [secret.name, "ghp_TESTONLY2"], { ...secret, rotated_at: when }),
  updatePolicy: example("updatePolicy", [secret.name, policy, 2], secret),
  listSecrets: example("listSecrets", [], [secret]),
  createClient: example("createClient", [{ name: client.name, public_jwk: jwk, scope }], client),
  updateScope: example("updateScope", [client.client_id, scope], client),
  revokeClient: example("revokeClient", [client.client_id], { ...client, status: "disabled" }),
  listClients: example("listClients", [], [client]),
  listAudit: example(
    "listAudit",
    [{ client_id: client.client_id, secret: secret.name, decision: "allowed", day: "2026-01-02", q: "user", limit: 5 }],
    { items: [entry], next_cursor: null, total: 1 },
  ),
  auditSummary: example("auditSummary", [{ client_id: client.client_id, secret: secret.name }], {
    total: 1, allowed: 1, denied: 0, pending: 0,
    days: [{ day: "2026-01-02", total: 1, denied: 0 }], hours: [{ weekday: 4, hour: 3, total: 1, denied: 0 }],
  }),
  approve: example("approve", ["APPROVAL"], { ...approval, status: "approved" }),
  deny: example("deny", ["APPROVAL"], { ...approval, status: "denied" }),
  listApprovals: example("listApprovals", [], [approval]),
  deleteSecret: example("deleteSecret", [secret.name], undefined),
  logout: example("logout", [], undefined),
} satisfies { [M in Exclude<Method, "login">]: Example<M> };

/* ---------- Recording ---------- */

interface Call { method: string; path: string; body?: unknown; answer: unknown }

let calls: Call[] = [];
let answers: unknown[] = [];

globalThis.fetch = async (url, init) => {
  const headers = new Headers(init?.headers);
  const method = init?.method ?? "GET";
  if (init?.credentials !== "include") throw new Error("a call without the session cookie");
  if (method !== "GET" && headers.get("X-CSRF-Token") !== session.csrf_token) throw new Error("a change without the CSRF token");
  const body = typeof init?.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
  const answer = answers.shift();
  calls.push({ method, path: String(url).replace(/([?&]tz=)[^&]+/, "$1Asia%2FKolkata"), body, answer });
  return answer === null ? new Response(null, { status: 204 }) : Response.json(answer);
};

// The browser's side of a passkey prompt. The Go test puts a real answer in.
const prompt = async () => ({ toJSON: () => "CREDENTIAL" });
Object.assign(globalThis, { PublicKeyCredential: { parseRequestOptionsFromJSON: (o: unknown) => o, parseCreationOptionsFromJSON: (o: unknown) => o } });
Object.defineProperty(globalThis, "navigator", { value: { credentials: { get: prompt, create: prompt } } });

const api = createHttpApi("");
const out: Array<{ name: string; calls: Call[] }> = [];
for (const { method, args, answers: list } of Object.values(examples)) {
  calls = [];
  answers = [...list];
  await (api[method] as (...a: unknown[]) => Promise<unknown>)(...args);
  if (answers.length > 0) throw new Error(`${method} made fewer calls than expected`);
  out.push({ name: method, calls });
}
console.log(JSON.stringify(out, null, 2));
