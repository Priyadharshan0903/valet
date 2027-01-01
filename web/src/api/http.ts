// Real adapter for the Go API (PLAN.md 6.2, D1 to D3). Signing in is a redirect
// to Valet and back, so login() leaves the page. After that, the HttpOnly session
// cookie does the rest, and getSession() returns the CSRF token for changes.

import type { AdminApi, Passkey, Session } from "./types";

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** What the browser's passkey prompt returns, ready to send. */
async function prompt(open: () => Promise<Credential | null>): Promise<unknown> {
  try {
    return ((await open()) as PublicKeyCredential).toJSON();
  } catch (e) {
    if (e instanceof Error && e.name === "InvalidStateError") throw new Error("This device already has a passkey for Valet.");
    if (e instanceof Error && e.name === "NotAllowedError") throw new Error("The passkey prompt was cancelled or took too long.");
    throw e;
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
  const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone; // days start at the owner's midnight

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
      try {
        await call("POST", "/auth/logout");
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 401)) throw e; // 401: the session is over already
      }
    },

    listPasskeys: () => call("GET", "/admin/passkeys"),
    async checkPasskey() {
      const options = await call<PublicKeyCredentialRequestOptionsJSON>("POST", "/admin/passkeys/check/options");
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
      const credential = await prompt(() => navigator.credentials.get({ publicKey }));
      await call("POST", "/admin/passkeys/check", { credential });
    },
    async addPasskey(name, code = "") {
      const options = await call<PublicKeyCredentialCreationOptionsJSON>("POST", "/admin/passkeys/options", { code });
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
      const credential = await prompt(() => navigator.credentials.create({ publicKey }));
      const added = await call<Omit<Passkey, "last_used_at">>("POST", "/admin/passkeys", { name, credential });
      return { ...added, last_used_at: null };
    },

    listSecrets: () => call("GET", "/admin/secrets"),
    putSecret: (i) => call("PUT", `/admin/secrets/${enc(i.name)}`, { value: i.value, policy: i.policy, revision: 0 }),
    rotateSecret: (n, value) => call("PUT", `/admin/secrets/${enc(n)}`, { value }),
    updatePolicy: (n, policy, revision) => call("PATCH", `/admin/secrets/${enc(n)}/policy`, { ...policy, revision }),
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
      q.set("tz", timeZone);
      return call("GET", `/admin/audit?${q}`);
    },
    auditSummary: (f = {}) => {
      const q = new URLSearchParams();
      for (const [k, v] of Object.entries(f)) if (v) q.set(k, String(v));
      q.set("tz", timeZone);
      return call("GET", `/admin/audit/summary?${q}`);
    },
  };
}
