import { useState } from "react";
import { api, type Approval, type ApprovalStatus } from "../api";
import { useStepUp } from "../components/StepUp";
import { useToast } from "../components/Toast";
import { Badge, Button, Chips, EmptyState, ErrorState, PageHeader, T, TableSkeleton, type Tone } from "../components/ui";
import { useAsync } from "../lib/useAsync";
import { relTime } from "../lib/validate";

const TONE: Record<ApprovalStatus, Tone> = {
  pending: "warn", approved: "ok", used: "neutral", denied: "bad", expired: "neutral",
};

export function ApprovalsPage() {
  const list = useAsync(() => api.listApprovals());
  const stepUp = useStepUp();
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);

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
        subtitle="Risky calls pause here. An approval is bound to the exact request, works once, and expires after 15 minutes."
      />
      {list.loading && !list.data ? (
        <TableSkeleton />
      ) : list.error ? (
        <ErrorState message={list.error} retry={list.reload} />
      ) : (
        <>
          <h2 style={{ fontSize: 14, fontWeight: 600, margin: "0 0 10px" }}>Waiting for you</h2>
          <div className={T.wrap}>
            {pending.length === 0 ? (
              <EmptyState title="Nothing waiting" body="Calls that match an approval route will show up here." />
            ) : (
              <table className={T.table}>
                <thead>
                  <tr><th>Request</th><th>Client</th><th>Secrets</th><th>Expires</th><th className={T.right}>Decision</th></tr>
                </thead>
                <tbody>
                  {pending.map((a) => (
                    <tr key={a.approval_id}>
                      <td>
                        <Badge>{a.method}</Badge> <span className="mono">{a.host}{a.path}</span>
                        <div className={T.hint}><span className="mono">{a.approval_id}</span></div>
                      </td>
                      <td>{a.client_name}</td>
                      <td><Chips items={a.secret_names} /></td>
                      <td>{relTime(a.expires_at)}</td>
                      <td className={T.right}>
                        <Button size="sm" variant="primary" busy={busy === a.approval_id} onClick={() => decide(a, "approve")}>Approve</Button>{" "}
                        <Button size="sm" variant="danger" disabled={busy === a.approval_id} onClick={() => decide(a, "deny")}>Deny</Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <h2 style={{ fontSize: 14, fontWeight: 600, margin: "28px 0 10px" }}>History</h2>
          <div className={T.wrap}>
            {history.length === 0 ? (
              <EmptyState title="No past approvals" />
            ) : (
              <table className={T.table}>
                <thead>
                  <tr><th>Request</th><th>Client</th><th>Status</th><th>Requested</th></tr>
                </thead>
                <tbody>
                  {history.map((a) => (
                    <tr key={a.approval_id}>
                      <td><Badge>{a.method}</Badge> <span className="mono">{a.host}{a.path}</span></td>
                      <td>{a.client_name}</td>
                      <td><Badge tone={TONE[a.status]} dot>{a.status}</Badge></td>
                      <td>{relTime(a.created_at)}</td>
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
