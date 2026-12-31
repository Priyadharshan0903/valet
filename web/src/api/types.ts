// Mirrors PLAN.md section 4 (data model) and section 6.2 (admin API).
// Secret values are write-only: no type here ever carries one back to the UI.

export type Location = "headers" | "query" | "body";

export interface SecretPolicy {
  allowed_hosts: string[];
  /** e.g. "GET /user/repos", "POST /repos/*\/issues" ("*" = one path segment) */
  allowed_routes: string[];
  allowed_in: Location[];
  approval_routes: string[];
}

export interface SecretMeta {
  name: string;
  /** last 4 chars only, for display */
  fingerprint: string;
  /** goes up with every change; a change names the one it is based on */
  revision: number;
  version: number;
  policy: SecretPolicy;
  created_at: string;
  rotated_at: string | null;
  last_used_at: string | null;
}

export interface ClientScope {
  secrets: string[];
  routes: string[];
  rate_limit_per_min: number;
}

export interface Client {
  client_id: string;
  name: string;
  /** RFC 7638 JWK thumbprint */
  jkt: string;
  scope: ClientScope;
  status: "active" | "disabled";
  token_version: number;
  created_at: string;
  last_seen_at: string | null;
}

export type ApprovalStatus = "pending" | "approved" | "denied" | "used" | "expired";

export interface Approval {
  approval_id: string;
  client_id: string;
  client_name: string;
  secret_names: string[];
  method: string;
  host: string;
  path: string;
  /** without the "?" */
  query: string;
  /** one "Name: value" per line; empty once decided */
  headers: string;
  headers_cut: boolean;
  /** start of the body, with unusual characters written out; empty once decided */
  body: string;
  /** size of the whole body in bytes */
  body_size: number;
  body_cut: boolean;
  status: ApprovalStatus;
  created_at: string;
  expires_at: string;
}

export type Decision = "allowed" | "pending_approval" | `denied:${string}`;

export interface AuditEntry {
  id: string;
  ts: string;
  client_id: string;
  client_name: string;
  secret_names: string[];
  method: string;
  host: string;
  path: string;
  decision: Decision;
  upstream_status: number | null;
  latency_ms: number;
  source_ip: string;
}

export interface AuditQuery {
  client_id?: string;
  /** only entries that used this secret */
  secret?: string;
  decision?: "allowed" | "denied" | "pending_approval";
  /** local calendar day, YYYY-MM-DD */
  day?: string;
  /** substring match on host, path, secret names and decision */
  q?: string;
  /** opaque; pass the previous page's next_cursor */
  cursor?: string;
  limit?: number;
}

export interface AuditPage {
  items: AuditEntry[];
  /** null when there are no more pages */
  next_cursor: string | null;
  /** matches for this query across all pages */
  total: number;
}

/** Pre-aggregated counts so the dashboard never downloads the raw log for charts. */
export interface AuditSummary {
  total: number;
  allowed: number;
  denied: number;
  pending: number;
  days: Array<{ day: string; total: number; denied: number }>;
  /** weekday 0 = Monday ... 6 = Sunday, hour 0..23 */
  hours: Array<{ weekday: number; hour: number; total: number; denied: number }>;
}

export interface Session {
  github_login: string;
  github_id: number;
}

/** Public data only. The private key never leaves the owner's device. */
export interface Passkey {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export interface PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
}

export interface CreateSecretInput {
  name: string;
  /** write-only; the caller must drop its copy right after the call */
  value: string;
  policy: SecretPolicy;
}

export interface CreateClientInput {
  name: string;
  public_jwk: PublicJwk;
  scope: ClientScope;
}

/** Everything the dashboard can ask the Go API to do (PLAN.md 6.2). */
export interface AdminApi {
  getSession(): Promise<Session | null>;
  login(): Promise<Session>;
  logout(): Promise<void>;

  listPasskeys(): Promise<Passkey[]>;
  /** opens the browser's passkey prompt; what needs [passkey] then works for 5 minutes */
  checkPasskey(): Promise<void>;
  /** the first one needs the code from `valetctl admin passkey-enroll`, every other one a check */
  addPasskey(name: string, code?: string): Promise<Passkey>;

  listSecrets(): Promise<SecretMeta[]>;
  /** a new secret; fails if the name is taken [passkey] */
  putSecret(input: CreateSecretInput): Promise<SecretMeta>;
  rotateSecret(name: string, value: string): Promise<SecretMeta>;
  /** fails if the secret has changed since `revision` */
  updatePolicy(name: string, policy: SecretPolicy, revision: number): Promise<SecretMeta>;
  deleteSecret(name: string): Promise<void>;

  listClients(): Promise<Client[]>;
  createClient(input: CreateClientInput): Promise<Client>;
  updateScope(id: string, scope: ClientScope): Promise<Client>;
  /** one click, no passkey, on purpose (PLAN.md 6.2) */
  revokeClient(id: string): Promise<Client>;

  listApprovals(): Promise<Approval[]>;
  approve(id: string): Promise<Approval>;
  deny(id: string): Promise<Approval>;

  listAudit(query?: AuditQuery): Promise<AuditPage>;
  auditSummary(filter?: { client_id?: string; secret?: string }): Promise<AuditSummary>;
}
