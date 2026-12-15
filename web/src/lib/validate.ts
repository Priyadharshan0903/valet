// Client-side mirrors of the server rules. The server stays the authority
// (deny by default); these only give fast feedback.

import type { PublicJwk, SecretPolicy } from "../api/types";

export const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const ROUTE_RE = /^(GET|HEAD|POST|PUT|PATCH|DELETE) \/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$/;

export function placeholder(name: string): string {
  return `{{secret:${name}}}`;
}

export function splitLines(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function validateSecretName(name: string): string | null {
  if (!SECRET_NAME_RE.test(name)) {
    return "Use A-Z, 0-9 and _, starting with a letter (max 64 characters).";
  }
  return null;
}

export function validateRoute(route: string): string | null {
  if (!ROUTE_RE.test(route)) return `"${route}" must look like "GET /path/*/segment".`;
  const path = route.slice(route.indexOf(" ") + 1);
  if (path.includes("..") || path.includes("//") || /%2f/i.test(path)) {
    return `"${route}" must be a normalised path (no "..", "//" or encoded slashes).`;
  }
  return null;
}

export function validatePolicy(p: SecretPolicy): string | null {
  if (p.allowed_hosts.length === 0) return "Add at least one allowed host.";
  for (const h of p.allowed_hosts) {
    if (h.includes("*")) return `"${h}": wildcards are not allowed in hosts (v1).`;
    if (!HOST_RE.test(h)) return `"${h}" is not a valid hostname.`;
  }
  if (p.allowed_routes.length === 0) return "Add at least one allowed route.";
  for (const r of [...p.allowed_routes, ...p.approval_routes]) {
    const err = validateRoute(r);
    if (err) return err;
  }
  if (p.allowed_in.length === 0) return "Pick at least one allowed location.";
  return null;
}

export function parsePublicJwk(text: string): { jwk?: PublicJwk; error?: string } {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return { error: "Not valid JSON." };
  }
  if (typeof v !== "object" || v === null) return { error: "Expected a JSON object." };
  const o = v as Record<string, unknown>;
  if ("d" in o) {
    return { error: "This contains a private key (\"d\"). Paste the public JWK only." };
  }
  if (o.kty !== "OKP" || o.crv !== "Ed25519" || typeof o.x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(o.x)) {
    return { error: 'Expected {"kty":"OKP","crv":"Ed25519","x":"<43 base64url chars>"}.' };
  }
  return { jwk: { kty: "OKP", crv: "Ed25519", x: o.x } };
}

export function relTime(iso: string | null, now = Date.now()): string {
  if (!iso) return "never";
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  if (s < 0) return `in ${fmt(-s)}`;
  if (s < 5) return "just now";
  return `${fmt(s)} ago`;
}

function fmt(s: number): string {
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  if (s < 86400) return `${Math.round(s / 3600)}h`;
  return `${Math.round(s / 86400)}d`;
}
