// Real adapter for the Go API (PLAN.md 6.2, D1 to D3). Not exercised until the
// backend exists. Assumptions to confirm in phase 8, all server-side:
//   - GET  /admin/session            -> { github_login, github_id, csrf_token } or 401
//   - GET  /auth/github/login        -> starts the OAuth flow (server-side code exchange)
//   - POST /auth/logout
//   - PUT  /admin/secrets/{name}     -> body { value, policy } (rotate sends value only)
//   - POST /admin/approvals/{id}/deny, /approve
//   - GET  /admin/audit?client_id&secret&decision&day&q&cursor&limit -> { items, next_cursor, total }
//   - GET  /admin/audit/summary?client_id&secret -> daily and weekday x hour counts (see AuditSummary)

import type { AdminApi, Session } from "./types";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

export function createHttpApi(base: string): AdminApi {
  let csrf = "";

  async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET") headers["X-CSRF-Token"] = csrf; // D2
    const res = await fetch(base + path, {
      method,
      headers,
      credentials: "include", // HttpOnly session cookie (D1)
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!res.ok) {
      // RFC 9457 problem+json with a stable "code"
      const p = (await res.json().catch(() => ({}))) as { code?: string; title?: string; detail?: string };
      throw new ApiError(res.status, p.code ?? "unknown", p.detail ?? p.title ?? `Request failed (${res.status})`);
    }
    return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
  }

  const enc = encodeURIComponent;

  return {
    async getSession() {
      try {
        const s = await call<Session & { csrf_token: string }>("GET", "/admin/session");
        csrf = s.csrf_token;
        return { github_login: s.github_login, github_id: s.github_id };
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    async login() {
      window.location.assign(`${base}/auth/github/login`);
      return new Promise<Session>(() => {}); // page navigates away
    },
    async logout() {
      await call("POST", "/auth/logout");
    },

    listSecrets: () => call("GET", "/admin/secrets"),
    putSecret: (i) => call("PUT", `/admin/secrets/${enc(i.name)}`, { value: i.value, policy: i.policy }),
    rotateSecret: (n, value) => call("PUT", `/admin/secrets/${enc(n)}`, { value }),
    updatePolicy: (n, policy) => call("PATCH", `/admin/secrets/${enc(n)}/policy`, policy),
    deleteSecret: (n) => call("DELETE", `/admin/secrets/${enc(n)}`),

    listClients: () => call("GET", "/admin/clients"),
    createClient: (i) => call("POST", "/admin/clients", i),
    updateScope: (id, scope) => call("PATCH", `/admin/clients/${enc(id)}/scope`, scope),
    revokeClient: (id) => call("POST", `/admin/clients/${enc(id)}/revoke`),

    listApprovals: () => call("GET", "/admin/approvals"),
    approve: (id) => call("POST", `/admin/approvals/${enc(id)}/approve`),
    deny: (id) => call("POST", `/admin/approvals/${enc(id)}/deny`),

    listAudit: (query = {}) => {
      const q = new URLSearchParams();
      for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== "") q.set(k, String(v));
      return call("GET", `/admin/audit?${q}`);
    },
    auditSummary: (f = {}) => {
      const q = new URLSearchParams();
      for (const [k, v] of Object.entries(f)) if (v) q.set(k, String(v));
      return call("GET", `/admin/audit/summary?${q}`);
    },
  };
}
