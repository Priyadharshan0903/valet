import { useState } from "react";
import { api, type AuditEntry } from "../api";
import { BrandIcon, BrandTile } from "../components/BrandIcon";
import { Badge, Button, CodeBlock, EmptyState, Method, PageHeader, SectionHead, T, Tabs } from "../components/ui";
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
          <BrandTile host={first.host} size={44} />
          <div className={s.bannerText}>
            <div className={s.bannerTitle}>
              {waiting.length === 1 ? "1 request is" : `${waiting.length} requests are`} waiting for your approval
            </div>
            <div className={s.bannerSub}>
              <strong>{first.client_name}</strong> wants to <Method>{first.method}</Method>
              <span className="mono">{first.host}{first.path}</span>
            </div>
          </div>
          <Button variant="primary" onClick={() => navigate("approvals")}>Review</Button>
        </div>
      )}

      <SectionHead title="Your secrets" action={<button className={T.linkBtn} onClick={() => navigate("secrets")}>Manage secrets &rarr;</button>} />
      {secrets.data && secrets.data.length === 0 ? (
        <div className={T.wrap}><EmptyState title="No secrets yet" body="Add one from the Secrets page." /></div>
      ) : (
        <div className={s.tiles} data-stagger>
          {(secrets.data ?? []).map((sec) => {
            const live = active(sec.last_used_at);
            const host = sec.policy.allowed_hosts[0];
            return (
              <button key={sec.name} className={`${s.tile} ${picked === sec.name ? s.tileOn : ""}`} aria-pressed={picked === sec.name}
                onClick={() => setPicked(picked === sec.name ? null : sec.name)}>
                <BrandTile host={host} />
                <span className={s.tileBody}>
                  <span className={`mono ${s.tileName}`}>{sec.name}</span>
                  <span className={s.tileMeta}>
                    {host}
                    {sec.policy.allowed_hosts.length > 1 ? ` +${sec.policy.allowed_hosts.length - 1}` : ""}
                  </span>
                  <span className={s.tileMeta}>
                    {sec.policy.allowed_routes.length === 0 ? "All routes" : `${sec.policy.allowed_routes.length} route${sec.policy.allowed_routes.length === 1 ? "" : "s"}`}
                    {" · "}used {relTime(sec.last_used_at)}
                  </span>
                </span>
                <Badge tone={live ? "ok" : "neutral"} dot={live}>{live ? "In use" : "Idle"}</Badge>
              </button>
            );
          })}
        </div>
      )}

      <div className={s.split}>
        <section>
          <SectionHead title="Quick start" />
          <div className={s.panel}>
            <Tabs label="Quick start" value={snippet} onChange={setSnippet}
              tabs={(Object.keys(SNIPPETS) as SnippetKey[]).map((k) => ({ value: k, label: SNIPPETS[k].label }))} />
            <div style={{ marginTop: 16 }}>
              <CodeBlock key={snippet} code={SNIPPETS[snippet].code} />
            </div>
          </div>
        </section>
        <section>
          <SectionHead title="Recent activity" action={<button className={T.linkBtn} onClick={() => navigate("audit", picked ? { secret: picked } : {})}>{picked ? "Open in audit log" : "Audit log"} &rarr;</button>} />
          {picked && (
            <div className={s.filterRow}>
              <span className={T.eyebrow}>Showing only</span>
              <button className={s.filterChip} onClick={() => setPicked(null)} aria-label={`Clear filter ${picked}`}>{picked} &times;</button>
            </div>
          )}
          <div className={s.panel}>
            {recent.length === 0 ? (
              <EmptyState title={picked ? `No activity for ${picked}` : "No activity yet"} />
            ) : (
              <ul className={s.feed} data-stagger key={picked ?? "all"}>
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
          </div>
        </section>
      </div>
    </>
  );
}
