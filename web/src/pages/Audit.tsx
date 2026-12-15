import { memo, useEffect, useMemo, useState } from "react";
import { api, type AuditEntry } from "../api";
import { BrandIcon } from "../components/BrandIcon";
import { Heatmap, type Metric } from "../components/Heatmap";
import {
  Badge, Method, Button, Chips, EmptyState, ErrorState, PageHeader, T, Tabs, inputClass, selectClass, type Tone,
} from "../components/ui";
import { prettyDay } from "../lib/dates";
import { navigate, useHashParams } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import { useInfinite, useSentinel } from "../lib/useInfinite";
import { relTime } from "../lib/validate";
import s from "./Audit.module.css";

const PAGE_SIZE = 50;
// Past this many rows, stop auto-loading on scroll so the DOM stays small; the
// user continues with an explicit button, or narrows the filters.
const AUTO_LOAD_CAP = 500;

function decisionTone(d: AuditEntry["decision"]): Tone {
  if (d === "allowed") return "ok";
  if (d === "pending_approval") return "warn";
  return "bad";
}

function decisionLabel(d: AuditEntry["decision"]): string {
  return d.startsWith("denied:") ? d.slice(7).replace(/_/g, " ") : d.replace(/_/g, " ");
}

type DecisionFilter = "all" | "allowed" | "denied" | "pending_approval";

const AuditRow = memo(function AuditRow({ r }: { r: AuditEntry }) {
  return (
    <tr>
      <td className={T.nowrap} title={r.ts}>
        {relTime(r.ts)}
        <div className={T.hint}>{r.client_name}</div>
      </td>
      <td>
        <div className={T.req}>
          <BrandIcon host={r.host} size={18} />
          <span><Method>{r.method}</Method> <span className="mono" style={{ overflowWrap: "anywhere" }}>{r.host}{r.path}</span></span>
        </div>
      </td>
      <td><Chips items={r.secret_names} /></td>
      <td className={T.nowrap}><Badge tone={decisionTone(r.decision)} dot>{decisionLabel(r.decision)}</Badge></td>
      <td className={T.nowrap}>
        <span className="mono">{r.upstream_status ?? (r.decision === "pending_approval" ? "waiting" : "blocked")}</span>
        <span className={T.hint}> &middot; <span className="mono">{r.latency_ms} ms</span></span>
      </td>
    </tr>
  );
});

function useDebounced<V>(value: V, ms: number): V {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return v;
}

export function AuditPage() {
  const params = useHashParams();
  const secret = params.get("secret") ?? "";
  const [clientId, setClientId] = useState("");
  const [decision, setDecision] = useState<DecisionFilter>("all");
  const [metric, setMetric] = useState<Metric>("all");
  const [day, setDay] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 250);

  const clients = useAsync(() => api.listClients());
  const secrets = useAsync(() => api.listSecrets());
  const summary = useAsync(() => api.auditSummary({ client_id: clientId || undefined, secret: secret || undefined }), [clientId, secret]);

  // Filters run on the server; the browser only ever holds the pages it has scrolled through.
  const rows = useInfinite(
    (cursor) =>
      api.listAudit({
        client_id: clientId || undefined,
        secret: secret || undefined,
        decision: decision === "all" ? undefined : decision,
        day: day ?? undefined,
        q: dq || undefined,
        cursor,
        limit: PAGE_SIZE,
      }),
    [clientId, secret, decision, day, dq],
  );
  const sentinel = useSentinel(rows.loadMore, rows.hasMore && !rows.loading && !rows.error && rows.items.length < AUTO_LOAD_CAP);

  const setSecret = (name: string) => navigate("audit", name ? { secret: name } : {}, { replace: true });
  const sm = summary.data;
  const dayLabel = useMemo(() => (day ? prettyDay(new Date(`${day}T00:00:00`)) : null), [day]);

  return (
    <>
      <PageHeader
        title="Audit log"
        subtitle="Every request Valet has handled, allowed or denied. Secret values and bodies are never logged. Kept for 90 days."
      />

      {sm ? (
        <Heatmap summary={sm} metric={metric} onMetric={setMetric} selectedDay={day} onSelectDay={setDay} />
      ) : summary.error ? (
        <ErrorState message={summary.error} retry={summary.reload} />
      ) : (
        <div className={s.heatPlaceholder} aria-busy="true" />
      )}

      <Tabs label="Decision" value={decision} onChange={setDecision} tabs={[
        { value: "all", label: "All", count: sm?.total },
        { value: "allowed", label: "Allowed", count: sm?.allowed },
        { value: "denied", label: "Denied", count: sm?.denied },
        { value: "pending_approval", label: "Pending approval", count: sm?.pending },
      ]} />

      <div className={T.toolbar}>
        <select className={selectClass} style={{ width: 190 }} aria-label="Client" value={clientId}
          onChange={(e) => setClientId(e.target.value)}>
          <option value="">All clients</option>
          {clients.data?.map((c) => <option key={c.client_id} value={c.client_id}>{c.name}</option>)}
        </select>
        <select className={selectClass} style={{ width: 190 }} aria-label="Secret" value={secret}
          onChange={(e) => setSecret(e.target.value)}>
          <option value="">All secrets</option>
          {secrets.data?.map((x) => <option key={x.name} value={x.name}>{x.name}</option>)}
          {secret && !secrets.data?.some((x) => x.name === secret) && <option value={secret}>{secret}</option>}
        </select>
        <input className={inputClass} style={{ width: 260 }} type="search" aria-label="Search" placeholder="Search host, path or decision"
          value={q} onChange={(e) => setQ(e.target.value)} />
        {dayLabel && (
          <Button size="sm" onClick={() => setDay(null)} aria-label={`Clear day filter ${dayLabel}`}>{dayLabel} &times;</Button>
        )}
        <span className={`${T.hint} ${T.toolbarEnd}`} aria-live="polite">
          {rows.loading ? "Loading…" : `${rows.total.toLocaleString()} result${rows.total === 1 ? "" : "s"}`}
        </span>
      </div>

      {rows.error && rows.items.length === 0 ? (
        <ErrorState message={rows.error} retry={rows.retry} />
      ) : rows.loading && rows.items.length === 0 ? (
        <div className={T.wrap} aria-busy="true">
          {Array.from({ length: 6 }, (_, i) => <div key={i} className={s.skelRow}><span /></div>)}
        </div>
      ) : rows.items.length === 0 ? (
        <div className={T.wrap}><EmptyState title="No matching requests" body="Try clearing the filters." /></div>
      ) : (
        <>
          <div className={`${T.wrap} ${rows.loading ? s.stale : ""}`} aria-busy={rows.loading}>
            <table className={T.table}>
              <thead>
                <tr>
                  <th>Time / client</th><th>Request</th><th>Secrets</th><th>Decision</th><th>Result</th>
                </tr>
              </thead>
              <tbody>
                {rows.items.map((r) => <AuditRow key={r.id} r={r} />)}
              </tbody>
            </table>
          </div>
          <div ref={sentinel} className={s.more} role="status">
            {rows.error ? (
              <>Could not load more. <button className={T.linkBtn} onClick={rows.retry}>Try again</button></>
            ) : rows.loadingMore ? (
              <>Loading more&hellip;</>
            ) : rows.hasMore ? (
              <>
                Showing {rows.items.length.toLocaleString()} of {rows.total.toLocaleString()} &middot;{" "}
                <button className={T.linkBtn} onClick={rows.loadMore}>Load {PAGE_SIZE} more</button>
              </>
            ) : (
              <>End of log &middot; {rows.total.toLocaleString()} entries</>
            )}
          </div>
        </>
      )}
    </>
  );
}
