import { useState } from "react";
import { api, type Client, type ClientScope } from "../api";
import { useStepUp } from "../components/StepUp";
import { useToast } from "../components/Toast";
import {
  Badge, Button, CheckGroup, CodeBlock, Chips, EmptyState, ErrorState, Field, Modal, PageHeader, T,
  TableSkeleton, Tabs, inputClass,
} from "../components/ui";
import { useAsync } from "../lib/useAsync";
import { parsePublicJwk, relTime, splitLines, validateRoute } from "../lib/validate";

type Dialog = { kind: "create" } | { kind: "scope"; client: Client } | null;

export function ClientsPage() {
  const list = useAsync(() => api.listClients());
  const secrets = useAsync(() => api.listSecrets());
  const [dialog, setDialog] = useState<Dialog>(null);
  const [revoking, setRevoking] = useState<string | null>(null);
  const [filter, setFilter] = useState<"all" | "active" | "revoked">("all");
  const toast = useToast();
  const close = () => setDialog(null);
  const secretNames = secrets.data?.map((s) => s.name) ?? [];
  const shown = (list.data ?? []).filter((x) => filter === "all" || (filter === "active") === (x.status === "active"));

  async function revoke(c: Client) {
    // One click, no passkey, no confirm: revoking must be instant (PLAN.md 6.2).
    setRevoking(c.client_id);
    try {
      await api.revokeClient(c.client_id);
      toast(`${c.name} revoked. Live tokens stop working on their next request.`);
      list.reload();
    } catch (e) {
      toast(e instanceof Error ? e.message : "Revoke failed", "bad");
    } finally {
      setRevoking(null);
    }
  }

  return (
    <>
      <PageHeader
        title="Clients"
        subtitle="Every client signs its requests with its own key. Valet keeps only the public half, so a leaked config file is useless."
        actions={<Button variant="primary" onClick={() => setDialog({ kind: "create" })}>Register client</Button>}
      />

      {list.loading && !list.data ? (
        <TableSkeleton />
      ) : list.error ? (
        <ErrorState message={list.error} retry={list.reload} />
      ) : list.data && list.data.length === 0 ? (
        <div className={T.wrap}>
          <EmptyState title="No clients yet" body="Create a key pair with valetctl, then register its public key here."
            action={<Button variant="primary" onClick={() => setDialog({ kind: "create" })}>Register client</Button>} />
        </div>
      ) : (
        <>
          <Tabs label="Filter clients" value={filter} onChange={setFilter} tabs={[
            { value: "all", label: "All", count: list.data?.length ?? 0 },
            { value: "active", label: "Active", count: list.data?.filter((x) => x.status === "active").length ?? 0 },
            { value: "revoked", label: "Revoked", count: list.data?.filter((x) => x.status !== "active").length ?? 0 },
          ]} />
          <div className={T.wrap} style={{ marginTop: 16 }}>
            <table className={T.table}>
              <thead>
                <tr>
                  <th>Client</th>
                  <th>Status</th>
                  <th>Secrets</th>
                  <th>Routes</th>
                  <th>Last seen</th>
                  <th />
                </tr>
              </thead>
              <tbody data-stagger>
                {shown.map((cl) => {
                  const active = cl.status === "active";
                  return (
                    <tr key={cl.client_id}>
                      <td className={T.nowrap}>
                        <div style={{ fontWeight: 500 }}>{cl.name}</div>
                        <div className={T.hint}><span className="mono">{cl.client_id}</span></div>
                      </td>
                      <td>
                        <Badge tone={active ? "ok" : "bad"} dot>{active ? "Active" : "Revoked"}</Badge>
                      </td>
                      <td><Chips items={cl.scope.secrets} label="Secrets" empty="none" /></td>
                      <td>
                        <Chips items={cl.scope.routes} max={1} label="Allowed routes"
                          empty={<Badge tone="info">All routes</Badge>} />
                      </td>
                      <td className={T.nowrap}>
                        {relTime(cl.last_seen_at)}
                        <div className={T.hint}><span className="mono">{cl.scope.rate_limit_per_min}/min limit</span></div>
                      </td>
                      <td className={T.right}>
                        <span className={`${T.btnRow} ${T.rowActions}`}>
                          <Button size="sm" onClick={() => setDialog({ kind: "scope", client: cl })} disabled={!active}>Edit access</Button>
                          <Button size="sm" variant="danger" busy={revoking === cl.client_id}
                            disabled={!active} onClick={() => revoke(cl)}>Revoke</Button>
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {shown.length === 0 && (
                  <tr><td colSpan={6}><EmptyState title="Nothing here" body="No clients match this filter." /></td></tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {dialog?.kind === "create" && (
        <CreateClientModal secretNames={secretNames} onClose={close}
          onSaved={() => (close(), toast("Client registered"), list.reload())} />
      )}
      {dialog?.kind === "scope" && (
        <ScopeModal client={dialog.client} secretNames={secretNames} onClose={close}
          onSaved={() => (close(), toast("Scope updated"), list.reload())} />
      )}
    </>
  );
}

function ScopeFields({
  secretNames, secrets, setSecrets, routes, setRoutes, rate, setRate,
}: {
  secretNames: string[];
  secrets: string[];
  setSecrets: (v: string[]) => void;
  routes: string;
  setRoutes: (v: string) => void;
  rate: string;
  setRate: (v: string) => void;
}) {
  return (
    <>
      <Field label="Secrets this client may use">
        {() =>
          secretNames.length === 0 ? (
            <span className={T.hint}>No secrets exist yet. Create one first.</span>
          ) : (
            <CheckGroup label="Secrets" options={secretNames.map((n) => ({ value: n, label: n }))}
              value={secrets} onChange={setSecrets} />
          )
        }
      </Field>
      <Field label="Routes (optional)" hint="Leave empty to allow every route the secrets' policies allow. Add routes only to narrow this client further.">
        {(id) => <textarea id={id} className={inputClass} value={routes} placeholder="All routes allowed"
          onChange={(e) => setRoutes(e.target.value)} />}
      </Field>
      <Field label="Rate limit (requests per minute)">
        {(id) => <input id={id} className={inputClass} type="number" min={1} max={6000} value={rate}
          onChange={(e) => setRate(e.target.value)} />}
      </Field>
    </>
  );
}

function parseScope(secrets: string[], routesText: string, rateText: string): { scope?: ClientScope; error?: string } {
  if (secrets.length === 0) return { error: "Pick at least one secret." };
  const routes = splitLines(routesText);
  for (const r of routes) {
    const e = validateRoute(r);
    if (e) return { error: e };
  }
  const rate = Number(rateText);
  if (!Number.isInteger(rate) || rate < 1 || rate > 6000) return { error: "Rate limit must be a whole number from 1 to 6000." };
  return { scope: { secrets, routes, rate_limit_per_min: rate } };
}

function CreateClientModal({ secretNames, onClose, onSaved }: { secretNames: string[]; onClose: () => void; onSaved: () => void }) {
  const stepUp = useStepUp();
  const [name, setName] = useState("");
  const [jwk, setJwk] = useState("");
  const [secrets, setSecrets] = useState<string[]>([]);
  const [routes, setRoutes] = useState("");
  const [rate, setRate] = useState("60");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const jwkErr = jwk ? parsePublicJwk(jwk).error ?? null : null;

  async function submit() {
    setError(null);
    if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(name)) return setError("Name: lowercase letters, digits and dashes (2 to 63 chars).");
    const j = parsePublicJwk(jwk);
    if (!j.jwk) return setError(j.error ?? "Invalid public key.");
    const s = parseScope(secrets, routes, rate);
    if (!s.scope) return setError(s.error ?? "Invalid scope.");
    setBusy(true);
    try {
      if (!(await stepUp(`Register client ${name}`))) return;
      await api.createClient({ name, public_jwk: j.jwk, scope: s.scope });
      onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Register client"
      description="Generate the key pair locally so the private key never leaves the client's machine."
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy} onClick={submit}>Register</Button>
        </>
      }
    >
      <div style={{ marginBottom: 18 }}>
        <CodeBlock label="Easiest: run this where the client runs" code="valetctl client create my-agent --secrets GITHUB_TOKEN" />
        <p className={T.hint} style={{ marginTop: 8 }}>
          It makes the key, saves it to ~/.config/valet/my-agent.key and registers the client, so there is nothing to
          paste. Use this form for a key that was made in another way.
        </p>
      </div>
      <Field label="Name">
        {(id) => <input id={id} className={inputClass} value={name} placeholder="claude-code-laptop" autoComplete="off"
          onChange={(e) => setName(e.target.value)} />}
      </Field>
      <Field label="Public key (JWK)" error={jwkErr} hint="Ed25519 public key only. Never paste a private key.">
        {(id) => <textarea id={id} className={inputClass} value={jwk} spellCheck={false}
          placeholder='{"kty":"OKP","crv":"Ed25519","x":"..."}' onChange={(e) => setJwk(e.target.value)} />}
      </Field>
      <ScopeFields secretNames={secretNames} secrets={secrets} setSecrets={setSecrets}
        routes={routes} setRoutes={setRoutes} rate={rate} setRate={setRate} />
      {error && <p role="alert" style={{ color: "var(--bad)", marginBottom: 12 }}>{error}</p>}
    </Modal>
  );
}

function ScopeModal({ client, secretNames, onClose, onSaved }: { client: Client; secretNames: string[]; onClose: () => void; onSaved: () => void }) {
  const stepUp = useStepUp();
  const [secrets, setSecrets] = useState(client.scope.secrets);
  const [routes, setRoutes] = useState(client.scope.routes.join("\n"));
  const [rate, setRate] = useState(String(client.scope.rate_limit_per_min));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setError(null);
    const p = parseScope(secrets, routes, rate);
    if (!p.scope) return setError(p.error ?? "Invalid scope.");
    const next = p.scope;
    const old = client.scope;
    // Widening needs a passkey; narrowing does not (PLAN.md 6.2).
    const widens =
      next.secrets.some((s) => !old.secrets.includes(s)) ||
      next.rate_limit_per_min > old.rate_limit_per_min ||
      (old.routes.length > 0 && (next.routes.length === 0 || next.routes.some((r) => !old.routes.includes(r))));
    setBusy(true);
    try {
      if (widens && !(await stepUp(`Widen access for ${client.name}`))) return;
      await api.updateScope(client.client_id, next);
      onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={`Access for ${client.name}`}
      description="Narrowing takes effect immediately. Widening asks for your passkey."
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={busy} onClick={submit}>Save scope</Button>
        </>
      }
    >
      <ScopeFields secretNames={secretNames} secrets={secrets} setSecrets={setSecrets}
        routes={routes} setRoutes={setRoutes} rate={rate} setRate={setRate} />
      {error && <p role="alert" style={{ color: "var(--bad)", marginBottom: 12 }}>{error}</p>}
    </Modal>
  );
}
