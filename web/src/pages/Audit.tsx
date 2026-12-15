import { useMemo, useState } from "react";
import { api, type AuditEntry } from "../api";
import { Badge, Chips, EmptyState, ErrorState, PageHeader, T, TableSkeleton, Tabs, inputClass, type Tone } from "../components/ui";
import { useAsync } from "../lib/useAsync";
import { relTime } from "../lib/validate";

function decisionTone(d: AuditEntry["decision"]): Tone {
  if (d === "allowed") return "ok";
  if (d === "pending_approval") return "warn";
  return "bad";
}

function decisionLabel(d: AuditEntry["decision"]): string {
  return d.startsWith("denied:") ? d.slice(7).replace(/_/g, " ") : d.replace(/_/g, " ");
}

type DecisionFilter = "all" | "allowed" | "denied" | "pending_approval";

export function AuditPage() {
  const [clientId, setClientId] = useState("");
  const [decision, setDecision] = useState<DecisionFilter>("all");
  const [q, setQ] = useState("");
  const clients = useAsync(() => api.listClients());
  const list = useAsync(() => api.listAudit(clientId ? { client_id: clientId } : undefined), [clientId]);

  const all = list.data ?? [];
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (list.data ?? []).filter((r) => {
      if (decision === "allowed" && r.decision !== "allowed") return false;
      if (decision === "pending_approval" && r.decision !== "pending_approval") return false;
      if (decision === "denied" && !r.decision.startsWith("denied")) return false;
      return !needle || `${r.host}${r.path} ${r.secret_names.join(" ")} ${r.decision}`.toLowerCase().includes(needle);
    });
  }, [list.data, decision, q]);

  return (
    <>
      <PageHeader
        title="Audit log"
        subtitle="Every request, allowed or denied. Entries never contain secret values or request and response bodies. Kept for 90 days."
      />
      <Tabs label="Decision" value={decision} onChange={setDecision} tabs={[
        { value: "all", label: "All", count: all.length },
        { value: "allowed", label: "Allowed", count: all.filter((r) => r.decision === "allowed").length },
        { value: "denied", label: "Denied", count: all.filter((r) => r.decision.startsWith("denied")).length },
        { value: "pending_approval", label: "Pending approval", count: all.filter((r) => r.decision === "pending_approval").length },
      ]} />
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", margin: "16px 0" }}>
        <select className={inputClass} style={{ width: 200 }} aria-label="Client" value={clientId} onChange={(e) => setClientId(e.target.value)}>
          <option value="">All clients</option>
          {clients.data?.map((c) => <option key={c.client_id} value={c.client_id}>{c.name}</option>)}
        </select>
        <input className={inputClass} style={{ width: 260 }} type="search" aria-label="Search" placeholder="Search host, path or secret"
          value={q} onChange={(e) => setQ(e.target.value)} />
      </div>

      {list.loading && !list.data ? (
        <TableSkeleton rows={5} />
      ) : list.error ? (
        <ErrorState message={list.error} retry={list.reload} />
      ) : rows.length === 0 ? (
        <div className={T.wrap}><EmptyState title="No matching requests" body="Try clearing the filters." /></div>
      ) : (
        <div className={T.wrap}>
          <table className={T.table}>
            <thead>
              <tr>
                <th>Time</th><th>Client</th><th>Request</th><th>Secrets</th><th>Decision</th><th>Upstream</th><th>Latency</th>
              </tr>
            </thead>
            <tbody data-stagger>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td title={r.ts}>{relTime(r.ts)}</td>
                  <td>{r.client_name}</td>
                  <td><Badge>{r.method}</Badge> <span className="mono">{r.host}{r.path}</span></td>
                  <td><Chips items={r.secret_names} /></td>
                  <td><Badge tone={decisionTone(r.decision)} dot>{decisionLabel(r.decision)}</Badge></td>
                  <td className="mono">{r.upstream_status ?? "-"}</td>
                  <td className="mono">{r.latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
