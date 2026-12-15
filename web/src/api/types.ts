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

export interface Session {
  github_login: string;
  github_id: number;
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

  listSecrets(): Promise<SecretMeta[]>;
  /** create or rotate [passkey] */
  putSecret(input: CreateSecretInput): Promise<SecretMeta>;
  rotateSecret(name: string, value: string): Promise<SecretMeta>;
  updatePolicy(name: string, policy: SecretPolicy): Promise<SecretMeta>;
  deleteSecret(name: string): Promise<void>;

  listClients(): Promise<Client[]>;
  createClient(input: CreateClientInput): Promise<Client>;
  updateScope(id: string, scope: ClientScope): Promise<Client>;
  /** one click, no passkey, on purpose (PLAN.md 6.2) */
  revokeClient(id: string): Promise<Client>;

  listApprovals(): Promise<Approval[]>;
  approve(id: string): Promise<Approval>;
  deny(id: string): Promise<Approval>;

  listAudit(filter?: { client_id?: string; since?: string }): Promise<AuditEntry[]>;
}
