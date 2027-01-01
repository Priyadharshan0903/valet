import { useState } from "react";
import { api, type Approval, type ApprovalStatus } from "../api";
import { BrandIcon } from "../components/BrandIcon";
import { useStepUp } from "../components/StepUp";
import { useToast } from "../components/Toast";
import { Badge, Method, Button, Chips, EmptyState, ErrorState, PageHeader, T, TableSkeleton, Tabs, type Tone } from "../components/ui";
import { useAsync } from "../lib/useAsync";
import { relTime } from "../lib/validate";
import s from "./Approvals.module.css";

const TONE: Record<ApprovalStatus, Tone> = {
  pending: "warn", approved: "ok", used: "neutral", denied: "bad", expired: "neutral",
};

/** Valet writes this in place of anything that looks like a key. */
const REDACTED = "[REDACTED:VALET]";

/** Headers and the start of the body. It is all text, so nothing in it can act on the page. */
function Details({ of: a }: { of: Approval }) {
  return (
    <>
      {(a.path + a.query).includes(REDACTED) && <div className={s.cut} role="note">A part of this address is hidden. Deny the request if you did not expect that.</div>}
      <pre className={s.body}>{a.headers}</pre>
      {a.headers_cut && <div className={s.cut} role="note">Some of the headers are cut or hidden. Deny the request if you did not expect that.</div>}
      {a.body_size === 0 ? <div className={T.hint}>No body</div> : <Body of={a} />}
    </>
  );
}

function Body({ of: a }: { of: Approval }) {
  return (
    <>
      <pre className={s.body}>{a.body}</pre>
      {a.body_cut && <div className={s.cut} role="note">A part of the body is cut or hidden. The whole body has {a.body_size.toLocaleString()} bytes. Deny the request if you did not expect that.</div>}
    </>
  );
}

export function ApprovalsPage() {
  // Requests come in while the page is open, and an agent is waiting on the other end.
  const list = useAsync(() => api.listApprovals(), [], 5000);
  const stepUp = useStepUp();
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const [tab, setTab] = useState<"pending" | "history">("pending");

  async function decide(a: Approval, verdict: "approve" | "deny") {
    setBusy(a.approval_id);
    try {
      // Approving needs a passkey (H2); denying does not.
      if (verdict === "approve" && !(await stepUp(`Approve ${a.method} ${a.host}${a.path} for ${a.client_name}`))) return;
      await (verdict === "approve" ? api.approve(a.approval_id) : api.deny(a.approval_id));
      toast(verdict === "approve" ? "Approved. The client can resend the request once." : "Denied.");
      list.reload();
    } catch (e) {
      toast(e instanceof Error ? e.message : "Action failed", "bad");
    } finally {
      setBusy(null);
    }
  }

  const pending = list.data?.filter((a) => a.status === "pending") ?? [];
  const history = list.data?.filter((a) => a.status !== "pending") ?? [];

  return (
    <>
      <PageHeader
        title="Approvals"
        subtitle="Risky calls wait here until you approve them. Each approval covers one exact request and expires after 15 minutes."
      />
      {list.loading && !list.data ? (
        <TableSkeleton />
      ) : list.error ? (
        <ErrorState message={list.error} retry={list.reload} />
      ) : (
        <>
          <Tabs label="Approvals" value={tab} onChange={setTab} tabs={[
            { value: "pending", label: "Waiting for you", count: pending.length },
            { value: "history", label: "History", count: history.length },
          ]} />
          <div className={T.wrap} style={{ marginTop: 16 }}>
            {tab === "pending" ? (
              pending.length === 0 ? (
                <EmptyState title="Nothing waiting" body="Calls that match an approval route will show up here." />
              ) : (
                <table className={T.table}>
                  <thead>
                    <tr><th>Request</th><th>Client</th><th>Secrets</th><th>Expires</th><th /></tr>
                  </thead>
                  <tbody data-stagger>
                    {pending.map((a) => (
                      <tr key={a.approval_id}>
                        <td>
                          <div className={T.req}>
                            <BrandIcon host={a.host} size={18} />
                            <div>
                              <Method>{a.method}</Method> <span className="mono">{a.host}{a.path}{a.query && `?${a.query}`}</span>
                              <Details of={a} />
                              <div className={T.hint}><span className="mono">{a.approval_id}</span></div>
                            </div>
                          </div>
                        </td>
                        <td>{a.client_name}</td>
                        <td><Chips items={a.secret_names} /></td>
                        <td className={T.nowrap}>{relTime(a.expires_at)}</td>
                        <td className={T.right}>
                          <span className={T.btnRow}>
                            <Button size="sm" variant="primary" busy={busy === a.approval_id} onClick={() => decide(a, "approve")}>Approve</Button>
                            <Button size="sm" variant="danger" disabled={busy === a.approval_id} onClick={() => decide(a, "deny")}>Deny</Button>
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )
            ) : history.length === 0 ? (
              <EmptyState title="No past approvals" />
            ) : (
              <table className={T.table}>
                <thead>
                  <tr><th>Request</th><th>Client</th><th>Status</th><th>Requested</th></tr>
                </thead>
                <tbody data-stagger>
                  {history.map((a) => (
                    <tr key={a.approval_id}>
                      <td><Method>{a.method}</Method> <span className="mono">{a.host}{a.path}</span></td>
                      <td>{a.client_name}</td>
                      <td><Badge tone={TONE[a.status]} dot>{a.status}</Badge></td>
                      <td className={T.nowrap}>{relTime(a.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </>
  );
}
