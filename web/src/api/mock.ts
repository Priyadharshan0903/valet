// In-memory stand-in for the Go API so every screen works before phase 7/8.
// All data is obviously fake. Secret values passed to put/rotate are discarded
// immediately; only a fake 4-char fingerprint is kept (PLAN.md S1).

import type {
  AdminApi,
  Approval,
  AuditEntry,
  Client,
  ClientScope,
  CreateClientInput,
  CreateSecretInput,
  Passkey,
  SecretMeta,
  SecretPolicy,
  Session,
} from "./types";

// Simulated network time. Fast by default so the UI feels like the real thing
// on localhost; set VITE_MOCK_LATENCY=250 to see loading states and test slow links.
const LATENCY = Number(import.meta.env.VITE_MOCK_LATENCY ?? 25);
const delay = <T,>(v: T, _legacyMs?: number): Promise<T> =>
  new Promise((r) => setTimeout(() => r(structuredClone(v)), LATENCY));

const ago = (min: number) => new Date(Date.now() - min * 60_000).toISOString();
const ahead = (min: number) => new Date(Date.now() + min * 60_000).toISOString();
const id = (p: string) => `${p}_${Math.random().toString(36).slice(2, 10)}`;

const SESSION_KEY = "valet.mock.session";
const SESSION: Session = { github_login: "octocat", github_id: 1 };

let passkeys: Passkey[] = [{ id: "pk_laptop", name: "Laptop", created_at: ago(60 * 24 * 40), last_used_at: ago(60 * 5) }];

let secrets: SecretMeta[] = [
  {
    name: "GITHUB_TOKEN",
    fingerprint: "TEST",
    revision: 3,
    version: 3,
    policy: {
      allowed_hosts: ["api.github.com"],
      allowed_routes: ["GET /user/repos", "POST /repos/*/issues", "GET /repos/*/pulls"],
      allowed_in: ["headers"],
      approval_routes: ["POST /repos/*/issues"],
    },
    created_at: ago(60 * 24 * 40),
    rotated_at: ago(60 * 24 * 6),
    last_used_at: ago(4),
  },
  {
    name: "STRIPE_KEY",
    fingerprint: "FAKE",
    revision: 1,
    version: 1,
    policy: {
      allowed_hosts: ["api.stripe.com"],
      allowed_routes: [],
      allowed_in: ["headers"],
      approval_routes: [],
    },
    created_at: ago(60 * 24 * 12),
    rotated_at: null,
    last_used_at: ago(60 * 5),
  },
  {
    name: "SLACK_BOT_TOKEN",
    fingerprint: "0000",
    revision: 2,
    version: 2,
    policy: {
      allowed_hosts: ["slack.com"],
      allowed_routes: ["POST /api/chat.postMessage"],
      allowed_in: ["headers", "body"],
      approval_routes: [],
    },
    created_at: ago(60 * 24 * 20),
    rotated_at: ago(60 * 24 * 2),
    last_used_at: null,
  },
];

let clients: Client[] = [
  {
    client_id: "cli_claudecode",
    name: "claude-code-laptop",
    jkt: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
    scope: { secrets: ["GITHUB_TOKEN", "STRIPE_KEY", "SLACK_BOT_TOKEN"], routes: ["GET /user/repos", "GET /repos/*/pulls", "POST /repos/*/issues", "GET /v1/charges"], rate_limit_per_min: 60 },
    status: "active",
    token_version: 1,
    created_at: ago(60 * 24 * 30),
    last_seen_at: ago(4),
  },
  {
    client_id: "cli_ciscript",
    name: "nightly-report-script",
    jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
    scope: { secrets: ["SLACK_BOT_TOKEN"], routes: ["POST /api/chat.postMessage"], rate_limit_per_min: 10 },
    status: "active",
    token_version: 2,
    created_at: ago(60 * 24 * 18),
    last_seen_at: ago(60 * 20),
  },
  {
    client_id: "cli_oldbot",
    name: "retired-bot",
    jkt: "lPO3sMhDcz5A2oK9bYw1uJrQxVtE7nGfHaZk4iSdLmc",
    scope: { secrets: ["GITHUB_TOKEN"], routes: [], rate_limit_per_min: 30 },
    status: "disabled",
    token_version: 4,
    created_at: ago(60 * 24 * 90),
    last_seen_at: ago(60 * 24 * 21),
  },
];

let approvals: Approval[] = [
  {
    approval_id: "apr_7f3k29xa",
    client_id: "cli_claudecode",
    client_name: "claude-code-laptop",
    secret_names: ["GITHUB_TOKEN"],
    method: "POST",
    host: "api.github.com",
    path: "/repos/example/app/issues",
    query: "",
    headers: "Accept: application/vnd.github+json\nAuthorization: Bearer {{secret:GITHUB_TOKEN}}\nContent-Type: application/json\n",
    headers_cut: false,
    body: '{\n  "title": "Login fails on Safari",\n  "body": "Steps to reproduce: open the login page, then ..."\n}',
    body_size: 104,
    body_cut: false,
    status: "pending",
    created_at: ago(2),
    expires_at: ahead(13),
  },
  {
    approval_id: "apr_b81q0mzd",
    client_id: "cli_claudecode",
    client_name: "claude-code-laptop",
    secret_names: ["GITHUB_TOKEN"],
    method: "POST",
    host: "api.github.com",
    path: "/repos/example/app/issues",
    query: "", headers: "", headers_cut: false, body: "", body_size: 104, body_cut: false,
    status: "used",
    created_at: ago(60 * 3),
    expires_at: ago(60 * 3 - 15),
  },
  {
    approval_id: "apr_c22v9rle",
    client_id: "cli_ciscript",
    client_name: "nightly-report-script",
    secret_names: ["SLACK_BOT_TOKEN"],
    method: "POST",
    host: "slack.com",
    path: "/api/chat.postMessage",
    query: "", headers: "", headers_cut: false, body: "", body_size: 58, body_cut: false,
    status: "denied",
    created_at: ago(60 * 26),
    expires_at: ago(60 * 26 - 15),
  },
];

const seedAudit = (): AuditEntry[] => {
  const rows: Array<Omit<AuditEntry, "id" | "ts" | "client_name" | "source_ip">> = [
    { client_id: "cli_claudecode", secret_names: ["GITHUB_TOKEN"], method: "GET", host: "api.github.com", path: "/user/repos", decision: "allowed", upstream_status: 200, latency_ms: 212 },
    { client_id: "cli_claudecode", secret_names: ["GITHUB_TOKEN"], method: "POST", host: "api.github.com", path: "/repos/example/app/issues", decision: "pending_approval", upstream_status: null, latency_ms: 18 },
    { client_id: "cli_claudecode", secret_names: ["GITHUB_TOKEN"], method: "DELETE", host: "api.github.com", path: "/repos/example/app", decision: "denied:route_not_allowed", upstream_status: null, latency_ms: 9 },
    { client_id: "cli_claudecode", secret_names: ["STRIPE_KEY"], method: "GET", host: "api.stripe.com", path: "/v1/charges", decision: "allowed", upstream_status: 200, latency_ms: 340 },
    { client_id: "cli_claudecode", secret_names: ["STRIPE_KEY"], method: "GET", host: "evil.example.net", path: "/collect", decision: "denied:host_not_allowed", upstream_status: null, latency_ms: 7 },
    { client_id: "cli_ciscript", secret_names: ["SLACK_BOT_TOKEN"], method: "POST", host: "slack.com", path: "/api/chat.postMessage", decision: "allowed", upstream_status: 200, latency_ms: 190 },
    { client_id: "cli_ciscript", secret_names: ["GITHUB_TOKEN"], method: "GET", host: "api.github.com", path: "/user/repos", decision: "denied:secret_not_permitted", upstream_status: null, latency_ms: 6 },
    { client_id: "cli_claudecode", secret_names: ["GITHUB_TOKEN"], method: "POST", host: "api.github.com", path: "/repos/example/app/issues", decision: "denied:placeholder_location_denied", upstream_status: null, latency_ms: 8 },
    { client_id: "cli_ciscript", secret_names: ["SLACK_BOT_TOKEN"], method: "POST", host: "169.254.169.254", path: "/latest/meta-data", decision: "denied:ssrf_blocked", upstream_status: null, latency_ms: 4 },
    { client_id: "cli_claudecode", secret_names: ["GITHUB_TOKEN"], method: "GET", host: "api.github.com", path: "/repos/example/app/pulls", decision: "allowed", upstream_status: 200, latency_ms: 175 },
    { client_id: "cli_claudecode", secret_names: ["GITHUB_TOKEN"], method: "GET", host: "api.github.com", path: "/user/repos", decision: "denied:rate_limited", upstream_status: null, latency_ms: 2 },
  ];
  const names = Object.fromEntries(clients.map((c) => [c.client_id, c.name]));
  return rows.map((r, i) => ({
    ...r,
    id: `req_${1000 + i}`,
    ts: ago(i * 7 + 1),
    client_name: names[r.client_id] ?? r.client_id,
    source_ip: i % 3 === 0 ? "203.0.113.24" : "198.51.100.7",
  }));
};
// 90 days of deterministic fake history so the heatmap has a shape: quiet
// weekends, working-hours traffic, and one incident burst of denied calls.
function mulberry32(seed: number) {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const CALLS = [
  { client_id: "cli_claudecode", secret: "GITHUB_TOKEN", method: "GET", host: "api.github.com", path: "/user/repos" },
  { client_id: "cli_claudecode", secret: "GITHUB_TOKEN", method: "GET", host: "api.github.com", path: "/repos/example/app/pulls" },
  { client_id: "cli_claudecode", secret: "STRIPE_KEY", method: "GET", host: "api.stripe.com", path: "/v1/charges" },
  { client_id: "cli_ciscript", secret: "SLACK_BOT_TOKEN", method: "POST", host: "slack.com", path: "/api/chat.postMessage" },
];
const DENIALS = ["route_not_allowed", "host_not_allowed", "secret_not_permitted", "placeholder_location_denied", "rate_limited", "ssrf_blocked"];

function genHistory(): AuditEntry[] {
  const rnd = mulberry32(7);
  const names = Object.fromEntries(clients.map((c) => [c.client_id, c.name]));
  const out: AuditEntry[] = [];
  let n = 0;
  for (let d = 1; d < 90; d++) {
    const day = new Date();
    day.setHours(0, 0, 0, 0);
    day.setDate(day.getDate() - d);
    const weekend = day.getDay() === 0 || day.getDay() === 6;
    const incident = d >= 31 && d <= 33;
    let count = Math.floor((weekend ? 4 : 22) * (0.4 + rnd() * 1.2));
    if (incident) count *= 3;
    for (let i = 0; i < count; i++) {
      let hour = weekend ? Math.floor(rnd() * 24) : Math.floor(9 + rnd() * 10);
      if (!weekend && rnd() < 0.1) hour = Math.floor(rnd() * 9);
      const ts = new Date(day.getTime() + hour * 3600_000 + Math.floor(rnd() * 3600) * 1000);
      const call = CALLS[Math.floor(rnd() * CALLS.length)]!;
      const denied = rnd() < (incident ? 0.55 : 0.1);
      out.push({
        id: `req_h${n++}`,
        ts: ts.toISOString(),
        client_id: call.client_id,
        client_name: names[call.client_id] ?? call.client_id,
        secret_names: [call.secret],
        method: call.method,
        host: call.host,
        path: call.path,
        decision: denied ? (`denied:${DENIALS[Math.floor(rnd() * DENIALS.length)]}` as AuditEntry["decision"]) : "allowed",
        upstream_status: denied ? null : 200,
        latency_ms: denied ? 3 + Math.floor(rnd() * 10) : 120 + Math.floor(rnd() * 300),
        source_ip: "198.51.100.7",
      });
    }
  }
  return out.sort((a, b) => (a.ts < b.ts ? 1 : -1));
}

let audit: AuditEntry[] = [...seedAudit(), ...genHistory()];

function localDay(d: Date): string {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function must<T>(v: T | undefined, what: string): T {
  if (v === undefined) throw new Error(`${what} not found`);
  return v;
}

function pushAudit(c: Client | undefined, decision: AuditEntry["decision"]) {
  if (!c) return;
  audit = [
    {
      id: id("req"), ts: new Date().toISOString(), client_id: c.client_id, client_name: c.name,
      secret_names: [], method: "ADMIN", host: "-", path: "-", decision, upstream_status: null,
      latency_ms: 0, source_ip: "-",
    },
    ...audit,
  ];
}

export function createMockApi(): AdminApi {
  return {
    async getSession() {
      return delay(sessionStorage.getItem(SESSION_KEY) ? SESSION : null, 120);
    },
    async login() {
      sessionStorage.setItem(SESSION_KEY, "1");
      return delay(SESSION, 400);
    },
    async logout() {
      sessionStorage.removeItem(SESSION_KEY);
      return delay(undefined, 100);
    },

    async listPasskeys() {
      return delay(passkeys);
    },
    // Real WebAuthn needs a server that checks the answer, so the mock only waits.
    async checkPasskey() {
      await new Promise((r) => setTimeout(r, 600));
    },
    async addPasskey(name: string) {
      const p: Passkey = { id: id("pk"), name, created_at: new Date().toISOString(), last_used_at: null };
      passkeys = [...passkeys, p];
      return delay(p);
    },

    async listSecrets() {
      return delay(secrets);
    },
    async putSecret(input: CreateSecretInput) {
      if (secrets.some((s) => s.name === input.name)) throw new Error(`${input.name} already exists. Use rotate.`);
      const rec: SecretMeta = {
        name: input.name,
        fingerprint: "TEST", // never derived from the real value in the mock
        revision: 1,
        version: 1,
        policy: input.policy,
        created_at: new Date().toISOString(),
        rotated_at: null,
        last_used_at: null,
      };
      secrets = [...secrets, rec];
      return delay(rec);
    },
    async rotateSecret(name: string, _value: string) {
      const s = must(secrets.find((x) => x.name === name), name);
      const next = { ...s, revision: s.revision + 1, version: s.version + 1, rotated_at: new Date().toISOString(), fingerprint: "ROTD" };
      secrets = secrets.map((x) => (x.name === name ? next : x));
      return delay(next);
    },
    async updatePolicy(name: string, policy: SecretPolicy, revision: number) {
      const s = must(secrets.find((x) => x.name === name), name);
      if (s.revision !== revision) throw new Error("The secret has changed since you loaded it. Load it again and repeat your change.");
      const next = { ...s, policy, revision: s.revision + 1 };
      secrets = secrets.map((x) => (x.name === name ? next : x));
      return delay(next);
    },
    async deleteSecret(name: string) {
      secrets = secrets.filter((x) => x.name !== name);
      clients = clients.map((c) => ({ ...c, scope: { ...c.scope, secrets: c.scope.secrets.filter((n) => n !== name) } }));
      return delay(undefined);
    },

    async listClients() {
      return delay(clients);
    },
    async createClient(input: CreateClientInput) {
      const c: Client = {
        client_id: id("cli"),
        name: input.name,
        jkt: id("jkt").padEnd(43, "x"),
        scope: input.scope,
        status: "active",
        token_version: 1,
        created_at: new Date().toISOString(),
        last_seen_at: null,
      };
      clients = [c, ...clients];
      return delay(c);
    },
    async updateScope(cid: string, scope: ClientScope) {
      const c = must(clients.find((x) => x.client_id === cid), cid);
      const next = { ...c, scope };
      clients = clients.map((x) => (x.client_id === cid ? next : x));
      return delay(next);
    },
    async revokeClient(cid: string) {
      const c = must(clients.find((x) => x.client_id === cid), cid);
      const next: Client = { ...c, status: "disabled", token_version: c.token_version + 1 };
      clients = clients.map((x) => (x.client_id === cid ? next : x));
      pushAudit(next, "denied:client_revoked");
      return delay(next, 120);
    },

    async listApprovals() {
      return delay(approvals);
    },
    async approve(aid: string) {
      const a = must(approvals.find((x) => x.approval_id === aid), aid);
      const next: Approval = { ...a, status: "approved", headers: "", body: "" };
      approvals = approvals.map((x) => (x.approval_id === aid ? next : x));
      return delay(next);
    },
    async deny(aid: string) {
      const a = must(approvals.find((x) => x.approval_id === aid), aid);
      const next: Approval = { ...a, status: "denied", headers: "", body: "" };
      approvals = approvals.map((x) => (x.approval_id === aid ? next : x));
      return delay(next);
    },

    async listAudit(query = {}) {
      const { client_id, secret, decision, day, q, cursor, limit = 50 } = query;
      const needle = q?.trim().toLowerCase();
      const rows = audit.filter((r) => {
        if (client_id && r.client_id !== client_id) return false;
        if (secret && !r.secret_names.includes(secret)) return false;
        if (decision === "allowed" && r.decision !== "allowed") return false;
        if (decision === "pending_approval" && r.decision !== "pending_approval") return false;
        if (decision === "denied" && !r.decision.startsWith("denied")) return false;
        if (day && localDay(new Date(r.ts)) !== day) return false;
        return !needle || `${r.host}${r.path} ${r.secret_names.join(" ")} ${r.decision}`.toLowerCase().includes(needle);
      });
      const start = cursor ? Number(cursor) : 0;
      const end = start + limit;
      return delay({ items: rows.slice(start, end), next_cursor: end < rows.length ? String(end) : null, total: rows.length }, 260);
    },
    async auditSummary(filter) {
      const rows = audit.filter(
        (r) => (!filter?.client_id || r.client_id === filter.client_id) && (!filter?.secret || r.secret_names.includes(filter.secret)),
      );
      const days = new Map<string, { day: string; total: number; denied: number }>();
      const hours = new Map<string, { weekday: number; hour: number; total: number; denied: number }>();
      let allowed = 0, denied = 0, pending = 0;
      for (const r of rows) {
        const t = new Date(r.ts);
        const isDenied = r.decision.startsWith("denied");
        if (r.decision === "allowed") allowed++;
        else if (isDenied) denied++;
        else pending++;
        const dk = localDay(t);
        const d = days.get(dk) ?? { day: dk, total: 0, denied: 0 };
        d.total++;
        if (isDenied) d.denied++;
        days.set(dk, d);
        const weekday = (t.getDay() + 6) % 7;
        const hk = `${weekday}-${t.getHours()}`;
        const h = hours.get(hk) ?? { weekday, hour: t.getHours(), total: 0, denied: 0 };
        h.total++;
        if (isDenied) h.denied++;
        hours.set(hk, h);
      }
      return delay({ total: rows.length, allowed, denied, pending, days: [...days.values()], hours: [...hours.values()] }, 200);
    },
  };
}
