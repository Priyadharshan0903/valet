import { useState } from "react";
import { api, type AuditEntry } from "../api";
import { BrandIcon, BrandTile, toneFor } from "../components/BrandIcon";
import { KeyCut } from "../components/KeyCut";
import { Badge, Button, CodeBlock, EmptyState, Method, PageHeader, Panel, SectionHead, T, Tabs } from "../components/ui";
import { navigate } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import { relTime } from "../lib/validate";
import s from "./Overview.module.css";

const SNIPPETS = {
  cli: {
    label: "valetctl",
    code: "valetctl secret set GITHUB_TOKEN\nvaletctl client create my-agent --secrets GITHUB_TOKEN\nvaletctl audit tail",
  },
  request: {
    label: "Proxy request",
    code:
      'POST https://api.<domain>/v1/proxy\nAuthorization: DPoP <access_token>\nDPoP: <proof>\n\n{\n  "method": "GET",\n  "url": "https://api.github.com/user/repos",\n  "headers": { "Authorization": "Bearer {{secret:GITHUB_TOKEN}}" }\n}',
  },
  placeholder: {
    label: "Placeholder",
    code: "Authorization: Bearer {{secret:GITHUB_TOKEN}}",
  },
} as const;
type SnippetKey = keyof typeof SNIPPETS;

const DAY = 24 * 3600 * 1000;

function tone(d: AuditEntry["decision"]) {
  return d === "allowed" ? "ok" : d === "pending_approval" ? "warn" : "bad";
}

export function OverviewPage({ login }: { login: string }) {
  const secrets = useAsync(() => api.listSecrets());
  const approvals = useAsync(() => api.listApprovals());
  const [picked, setPicked] = useState<string | null>(null);
  const audit = useAsync(() => api.listAudit({ limit: 5, secret: picked ?? undefined }), [picked]);
  const [snippet, setSnippet] = useState<SnippetKey>("cli");

  const waiting = approvals.data?.filter((a) => a.status === "pending") ?? [];
  const first = waiting[0];
  const recent = audit.data?.items ?? [];
  const active = (t: string | null) => t !== null && Date.now() - new Date(t).getTime() < DAY;

  return (
    <>
      <PageHeader title={`Welcome back, ${login}`} subtitle="Here is what your agents have been doing." />

      {first && (
        <div className={s.banner} role="status">
          <span className={s.bannerMark} aria-hidden />
          <BrandTile host={first.host} size={42} />
          <div className={s.bannerText}>
            <div className={s.bannerTitle}>
              {waiting.length === 1 ? "1 request is" : `${waiting.length} requests are`} waiting for your approval
            </div>
            <div className={s.bannerSub}>
              <strong>{first.client_name}</strong> wants to <Method>{first.method}</Method>
              <span className="mono">{first.host}{first.path}</span>
            </div>
          </div>
          <Button variant="primary" onClick={() => navigate("approvals")}>{waiting.length === 1 ? "Review request" : "Review requests"}</Button>
        </div>
      )}

      <SectionHead title="Your secrets" action={<button className={T.linkBtn} onClick={() => navigate("secrets")}>Manage secrets</button>} />
      {secrets.data && secrets.data.length === 0 ? (
        <div className={T.wrap}>
          <EmptyState title="No secrets yet" body="Add an API key, then give an agent a placeholder for it."
            action={<Button variant="primary" onClick={() => navigate("secrets")}>Add a secret</Button>} />
        </div>
      ) : (
        <div className={s.tiles}>
          {(secrets.data ?? []).map((sec) => {
            const live = active(sec.last_used_at);
            const host = sec.policy.allowed_hosts[0];
            const routes = sec.policy.allowed_routes.length;
            const on = picked === sec.name;
            return (
              <button key={sec.name} className={`${s.tile} ${on ? s.tileOn : ""}`} aria-pressed={on} data-shimmer
                style={{ ["--tone" as string]: toneFor(host) }}
                title={on ? "Show activity for all secrets" : `Show only ${sec.name} in recent activity`}
                onClick={() => setPicked(on ? null : sec.name)}>
                <span className={s.tileTop}>
                  <KeyCut seed={sec.name} className={s.tileCut} />
                  <span className={s.tileIcon}><BrandIcon host={host} size={22} /></span>
                  <span className={`mono ${s.tileName}`}>{sec.name}</span>
                  <span className={s.tileHost}>
                    {host ?? "No host allowed yet"}
                    {sec.policy.allowed_hosts.length > 1 ? ` and ${sec.policy.allowed_hosts.length - 1} more` : ""}
                  </span>
                </span>
                <span className={s.tileFoot}>
                  <span><strong>{routes === 0 ? "All" : routes}</strong> {routes === 1 ? "route" : "routes"}</span>
                  <span><strong>v{sec.version}</strong></span>
                  <span>used <strong>{relTime(sec.last_used_at)}</strong></span>
                  <span className={s.tileStatus}><Badge tone={live ? "ok" : "neutral"} dot={live}>{live ? "In use" : "Idle"}</Badge></span>
                </span>
              </button>
            );
          })}
        </div>
      )}

      <div className={s.split}>
        <Panel title="Quick start">
          <Tabs label="Quick start" value={snippet} onChange={setSnippet}
            tabs={(Object.keys(SNIPPETS) as SnippetKey[]).map((k) => ({ value: k, label: SNIPPETS[k].label }))} />
          <div style={{ marginTop: 16 }}>
            <CodeBlock key={snippet} code={SNIPPETS[snippet].code} />
          </div>
        </Panel>
        <Panel
          title={picked ? `Activity for ${picked}` : "Recent activity"}
          action={
            <span className={s.panelActions}>
              {picked && <button className={s.filterChip} onClick={() => setPicked(null)}>Show all</button>}
              <button className={T.linkBtn} onClick={() => navigate("audit", picked ? { secret: picked } : {})}>Open audit log</button>
            </span>
          }
          flush
        >
          {recent.length === 0 ? (
            <EmptyState title={picked ? `No activity for ${picked}` : "No activity yet"}
              body={picked ? undefined : "Requests your agents send through Valet show up here."} />
          ) : (
            <ul className={s.feed} key={picked ?? "all"}>
              {recent.map((r) => (
                <li key={r.id}>
                  <BrandIcon host={r.host} size={18} />
                  <span className={s.feedMain}>
                    <Method>{r.method}</Method> <span className={`mono ${s.feedPath}`}>{r.host}{r.path}</span>
                  </span>
                  <span className={s.feedMeta}>
                    <Badge tone={tone(r.decision)} dot>{r.decision.replace(/^denied:/, "").replace(/_/g, " ")}</Badge>
                    <span className={s.feedTime}>{relTime(r.ts)}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}
